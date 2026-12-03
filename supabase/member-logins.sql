-- GingerBooks: each app user gets their own cloud login ("member login").
-- Safe to run more than once. Run the whole block in Supabase > SQL Editor.
--
-- How it works
--  * The books row stays owned by the main (owner) cloud account.
--  * book_members links a member's own cloud login to one app user (by the app user's id).
--  * The member's role and active/disabled status are read live from the users list inside the books,
--    so disabling or deleting a user in the app cuts their cloud access at once.
--  * Staff can read and enter data. Only the owner account and Admin users can change users or roles,
--    manage guests, or answer auditor queries.

create table if not exists public.book_members (
  member     uuid primary key references auth.users(id) on delete cascade,
  owner      uuid not null references auth.users(id) on delete cascade,
  app_user   text not null,
  created_at timestamptz not null default now(),
  unique (owner, app_user));
alter table public.book_members enable row level security;

-- Role of the signed-in cloud login in the books of owner o: 'Owner', 'Admin', 'Staff' or null (no access).
create or replace function public.book_role(o uuid) returns text
language plpgsql stable security definer set search_path = public as $$
declare r text;
begin
  if auth.uid() is null or o is null then return null; end if;
  if auth.uid() = o then return 'Owner'; end if;
  select coalesce(u->>'role', 'Staff') into r
    from public.book_members m
    join public.books b on b.user_id = m.owner
    cross join lateral jsonb_array_elements(coalesce(b.data #> '{settings,users}', '[]'::jsonb)) u
   where m.member = auth.uid() and m.owner = o
     and u->>'id' = m.app_user and coalesce(u->>'active', 'true') <> 'false'
   limit 1;
  return r;
end $$;
create or replace function public.is_book_member(o uuid) returns boolean language sql stable security definer set search_path = public as $$ select public.book_role(o) is not null $$;
create or replace function public.is_book_admin(o uuid)  returns boolean language sql stable security definer set search_path = public as $$ select public.book_role(o) in ('Owner','Admin') $$;
-- Same check for a storage folder name (text); anything that is not a uuid gets no access.
create or replace function public.is_book_member_folder(f text) returns boolean language plpgsql stable security definer set search_path = public as $$
begin
  if f is null or f !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' then return false; end if;
  return public.is_book_member(f::uuid);
end $$;
revoke all on function public.book_role(uuid), public.is_book_member(uuid), public.is_book_admin(uuid), public.is_book_member_folder(text) from public, anon;
grant execute on function public.book_role(uuid), public.is_book_member(uuid), public.is_book_admin(uuid), public.is_book_member_folder(text) to authenticated;

drop policy if exists "member reads own link" on public.book_members;
create policy "member reads own link" on public.book_members for select using (member = auth.uid() or public.is_book_admin(owner));
revoke all on public.book_members from anon, authenticated;
grant select on public.book_members to authenticated;
grant select, insert, update, delete on public.book_members to service_role;

-- Books: members read and save the owner's books. A member login can never create books of its own.
drop policy if exists "members read books" on public.books;
drop policy if exists "members update books" on public.books;
create policy "members read books"   on public.books for select using (public.is_book_member(user_id));
create policy "members update books" on public.books for update using (public.is_book_member(user_id)) with check (public.is_book_member(user_id));
drop policy if exists "insert own books" on public.books;
create policy "insert own books" on public.books for insert with check (
  auth.uid() = user_id
  and not exists (select 1 from public.book_guests g where g.guest = auth.uid())
  and not exists (select 1 from public.book_members m where m.member = auth.uid()));

-- Staff protection, enforced by the database: a Staff login cannot add, remove, promote, disable
-- or change other users. It may change its own user name, name, email and password.
create or replace function public.books_member_guard() returns trigger
language plpgsql security definer set search_path = public as $$
declare me uuid := auth.uid(); m public.book_members%rowtype; r text; ou jsonb; nu jsonb; o jsonb; n jsonb;
  own_free text[] := array['user','full','email','salt','hash','mustChange','lastLogin'];
begin
  if me is null or me = old.user_id then return new; end if;   -- owner account or the service role
  new.user_id := old.user_id;
  select * into m from public.book_members bm where bm.member = me and bm.owner = old.user_id;
  if not found then raise exception 'This cloud login is not a member of these books.'; end if;
  select coalesce(u->>'role', 'Staff') into r from jsonb_array_elements(coalesce(old.data #> '{settings,users}', '[]'::jsonb)) u
   where u->>'id' = m.app_user and coalesce(u->>'active', 'true') <> 'false' limit 1;
  if r is null then raise exception 'This user is disabled in GingerBooks.'; end if;
  if r = 'Admin' then return new; end if;
  ou := coalesce(old.data #> '{settings,users}', '[]'::jsonb);
  nu := coalesce(new.data #> '{settings,users}', '[]'::jsonb);
  if (select coalesce(array_agg(x->>'id' order by x->>'id'), '{}') from jsonb_array_elements(ou) x)
     is distinct from (select coalesce(array_agg(x->>'id' order by x->>'id'), '{}') from jsonb_array_elements(nu) x) then
    raise exception 'Only an administrator can add or remove users.';
  end if;
  for o in select value from jsonb_array_elements(ou) loop
    select x into n from jsonb_array_elements(nu) x where x->>'id' = o->>'id' limit 1;
    if o->>'id' = m.app_user then
      if (o - own_free) is distinct from (n - own_free) then raise exception 'Only an administrator can change roles or switch users on or off.'; end if;
    elsif (o - 'lastLogin') is distinct from (n - 'lastLogin') then
      raise exception 'Only an administrator can change other users.';
    end if;
  end loop;
  return new;
end $$;
drop trigger if exists books_member_guard on public.books;
create trigger books_member_guard before update on public.books for each row execute function public.books_member_guard();
revoke all on function public.books_member_guard() from public, anon, authenticated;

-- Attachments: members read, add and remove files in the owner's folder.
drop policy if exists "members read attachments" on storage.objects;
drop policy if exists "members add attachments" on storage.objects;
drop policy if exists "members update attachments" on storage.objects;
drop policy if exists "members delete attachments" on storage.objects;
create policy "members read attachments"   on storage.objects for select to authenticated using (bucket_id = 'attachments' and public.is_book_member_folder((storage.foldername(name))[1]));
create policy "members add attachments"    on storage.objects for insert to authenticated with check (bucket_id = 'attachments' and public.is_book_member_folder((storage.foldername(name))[1]));
create policy "members update attachments" on storage.objects for update to authenticated using (bucket_id = 'attachments' and public.is_book_member_folder((storage.foldername(name))[1]));
create policy "members delete attachments" on storage.objects for delete to authenticated using (bucket_id = 'attachments' and public.is_book_member_folder((storage.foldername(name))[1]));

-- Guests: Admin users manage guests too (list, extend, end).
drop policy if exists "admins read guests" on public.book_guests;
drop policy if exists "admins update guests" on public.book_guests;
drop policy if exists "admins delete guests" on public.book_guests;
create policy "admins read guests"   on public.book_guests for select using (public.is_book_admin(owner));
create policy "admins update guests" on public.book_guests for update using (public.is_book_admin(owner)) with check (public.is_book_admin(owner));
create policy "admins delete guests" on public.book_guests for delete using (public.is_book_admin(owner));

-- Auditor queries: Admin users read, reply, resolve and clear, as the owner account can.
create or replace function public.book_queries_fill() returns trigger language plpgsql security definer set search_path = public as $$
declare r public.book_queries%rowtype; g public.book_guests%rowtype;
begin
  new.author := auth.uid(); new.created_at := now(); new.status := 'open'; new.resolved_at := null; new.resolved_by := null;
  if new.thread is not null then
    select * into r from public.book_queries q where q.id = new.thread and q.thread is null;
    if not found then raise exception 'Query not found'; end if;
    new.owner := r.owner; new.guest := r.guest; new.guest_email := r.guest_email;
    new.rec_type := r.rec_type; new.rec_id := r.rec_id; new.rec_label := r.rec_label;
  end if;
  if public.is_book_admin(new.owner) then
    if new.thread is null then raise exception 'Only a guest can start a query'; end if;
    new.by_owner := true; new.author_name := left(coalesce(new.author_name, 'Owner'), 80);
  else
    select * into g from public.book_guests bg where bg.owner = new.owner and bg.guest = auth.uid() and bg.expires_at > now() limit 1;
    if not found then raise exception 'Guest access has ended'; end if;
    if new.thread is not null and r.guest <> auth.uid() then raise exception 'Not your query'; end if;
    new.guest := auth.uid(); new.by_owner := false;
    new.author_name := left(coalesce(nullif(g.name, ''), g.email, 'Guest'), 80);
    if new.thread is null then new.guest_email := g.email; end if;
  end if;
  return new;
end $$;
revoke all on function public.book_queries_fill() from public, anon, authenticated;
drop policy if exists "read queries" on public.book_queries;
drop policy if exists "add queries" on public.book_queries;
drop policy if exists "owner resolves queries" on public.book_queries;
drop policy if exists "owner clears queries" on public.book_queries;
create policy "read queries" on public.book_queries for select using (public.is_book_admin(owner) or (guest = auth.uid() and exists (select 1 from public.book_guests g where g.owner = book_queries.owner and g.guest = auth.uid() and g.expires_at > now())));
create policy "add queries" on public.book_queries for insert with check (author = auth.uid() and (public.is_book_admin(owner) or exists (select 1 from public.book_guests g where g.owner = book_queries.owner and g.guest = auth.uid() and g.expires_at > now())));
create policy "owner resolves queries" on public.book_queries for update using (public.is_book_admin(owner)) with check (public.is_book_admin(owner));
create policy "owner clears queries" on public.book_queries for delete using (public.is_book_admin(owner));
