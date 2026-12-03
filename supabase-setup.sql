-- GingerBooks cloud sync: run once in Supabase > SQL Editor
create table if not exists public.books (
  user_id    uuid primary key default auth.uid() references auth.users(id) on delete cascade,
  data       jsonb       not null,
  version    bigint      not null default 1,
  updated_at timestamptz not null default now()
);
alter table public.books enable row level security;
create policy "read own books"   on public.books for select using (auth.uid() = user_id);
create policy "insert own books" on public.books for insert with check (auth.uid() = user_id);
create policy "update own books" on public.books for update using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- Newer Supabase projects do not grant table rights automatically.
grant usage on schema public to authenticated;
grant select, insert, update on public.books to authenticated;
revoke all on public.books from anon;

-- Attachments (bills, scans, PDFs): private bucket, each user only sees their own folder.
insert into storage.buckets (id, name, public, file_size_limit) values ('attachments','attachments', false, 10485760) on conflict (id) do nothing;
create policy "read own attachments" on storage.objects for select to authenticated using (bucket_id = 'attachments' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "add own attachments" on storage.objects for insert to authenticated with check (bucket_id = 'attachments' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "update own attachments" on storage.objects for update to authenticated using (bucket_id = 'attachments' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "delete own attachments" on storage.objects for delete to authenticated using (bucket_id = 'attachments' and (storage.foldername(name))[1] = auth.uid()::text);
-- Guest (view-only) access with an end date, enforced by the database.
create table if not exists public.book_guests (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null default auth.uid() references auth.users(id) on delete cascade,
  guest uuid not null references auth.users(id) on delete cascade,
  email text, name text,
  expires_at timestamptz not null,
  created_at timestamptz not null default now(),
  last_seen timestamptz,
  unique (owner, guest));
alter table public.book_guests enable row level security;
create policy "owner reads guests" on public.book_guests for select using (owner = auth.uid() or guest = auth.uid());
create policy "owner updates guests" on public.book_guests for update using (owner = auth.uid()) with check (owner = auth.uid());
create policy "owner deletes guests" on public.book_guests for delete using (owner = auth.uid());
grant select, update, delete on public.book_guests to authenticated;
create policy "guests read books" on public.books for select using (exists (select 1 from public.book_guests g where g.owner = books.user_id and g.guest = auth.uid() and g.expires_at > now()));
drop policy if exists "insert own books" on public.books;
create policy "insert own books" on public.books for insert with check (auth.uid() = user_id and not exists (select 1 from public.book_guests g where g.guest = auth.uid()));
create policy "guests read attachments" on storage.objects for select to authenticated using (bucket_id = 'attachments' and exists (select 1 from public.book_guests g where g.owner::text = (storage.foldername(name))[1] and g.guest = auth.uid() and g.expires_at > now()));
create or replace function public.guest_seen() returns void language sql security definer set search_path = public as $$ update public.book_guests set last_seen = now() where guest = auth.uid() $$;
revoke all on function public.guest_seen() from public, anon;
grant execute on function public.guest_seen() to authenticated;

-- Guests read through a filtered copy: optional financial-year limit, no worker personal details, no app password hashes.
alter table public.book_guests add column if not exists fy_from date, add column if not exists fy_to date;
drop policy if exists "guests read books" on public.books;
create or replace function public.guest_books() returns table(owner uuid, data jsonb, expires_at timestamptz, fy_from date, fy_to date)
language plpgsql security definer set search_path = public as $$
declare g public.book_guests%rowtype; d jsonb; k text;
begin
  select * into g from public.book_guests bg where bg.guest = auth.uid() and bg.expires_at > now() order by bg.created_at desc limit 1;
  if not found then return; end if;
  select b.data into d from public.books b where b.user_id = g.owner;
  if d is null then return; end if;
  if g.fy_from is not null then
    foreach k in array array['sales','purchases','salesReturns','purchaseReturns','orders','production','adjustments','receipts','expenses','bankTxns','payroll','audit'] loop
      if d ? k then
        d := jsonb_set(d, array[k], coalesce((select jsonb_agg(e) from jsonb_array_elements(d->k) e where (e->>'date') >= g.fy_from::text and (e->>'date') <= coalesce(g.fy_to, '9999-12-31'::date)::text), '[]'::jsonb));
      end if;
    end loop;
  end if;
  if d ? 'workers' then
    d := jsonb_set(d, '{workers}', coalesce((select jsonb_agg(e - 'dob' - 'phone' - 'address' - 'idProof' - 'payTo' - 'emergency' - 'remarks') from jsonb_array_elements(d->'workers') e), '[]'::jsonb));
  end if;
  if d ? 'settings' then d := jsonb_set(d, '{settings,users}', '[]'::jsonb); end if;
  update public.book_guests set last_seen = now() where id = g.id;
  return query select g.owner, d, g.expires_at, g.fy_from, g.fy_to;
end $$;
revoke all on function public.guest_books() from public, anon;
grant execute on function public.guest_books() to authenticated;


-- The guest-admin function works with the service role. Newer Supabase projects do not grant it table rights automatically.
grant usage on schema public to service_role;
grant select, insert, update, delete on public.books, public.book_guests to service_role;

-- Auditor queries: a guest raises a question on a record, admins reply and mark it resolved.
-- Queries live in their own table, so a guest can write here but still never touch the books.
create table if not exists public.book_queries (
  id          uuid primary key default gen_random_uuid(),
  owner       uuid not null references auth.users(id) on delete cascade,
  guest       uuid not null references auth.users(id) on delete cascade,
  thread      uuid references public.book_queries(id) on delete cascade,
  author      uuid not null default auth.uid(),
  author_name text,
  guest_email text,
  by_owner    boolean not null default false,
  rec_type    text, rec_id text, rec_label text,
  body        text not null check (char_length(body) between 1 and 2000),
  status      text not null default 'open' check (status in ('open','resolved')),
  resolved_at timestamptz, resolved_by text,
  created_at  timestamptz not null default now());
create index if not exists book_queries_owner on public.book_queries(owner, created_at);
alter table public.book_queries enable row level security;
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
  if auth.uid() = new.owner then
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
create or replace function public.book_queries_reopen() returns trigger language plpgsql security definer set search_path = public as $$
begin
  if new.thread is not null and not new.by_owner then
    update public.book_queries set status = 'open', resolved_at = null, resolved_by = null where id = new.thread and status = 'resolved';
  end if;
  return null;
end $$;
drop trigger if exists book_queries_fill on public.book_queries;
create trigger book_queries_fill before insert on public.book_queries for each row execute function public.book_queries_fill();
drop trigger if exists book_queries_reopen on public.book_queries;
create trigger book_queries_reopen after insert on public.book_queries for each row execute function public.book_queries_reopen();
revoke all on function public.book_queries_fill(), public.book_queries_reopen() from public, anon, authenticated;
drop policy if exists "read queries" on public.book_queries;
drop policy if exists "add queries" on public.book_queries;
drop policy if exists "owner resolves queries" on public.book_queries;
drop policy if exists "owner clears queries" on public.book_queries;
create policy "read queries" on public.book_queries for select using (owner = auth.uid() or (guest = auth.uid() and exists (select 1 from public.book_guests g where g.owner = book_queries.owner and g.guest = auth.uid() and g.expires_at > now())));
create policy "add queries" on public.book_queries for insert with check (author = auth.uid() and (owner = auth.uid() or exists (select 1 from public.book_guests g where g.owner = book_queries.owner and g.guest = auth.uid() and g.expires_at > now())));
create policy "owner resolves queries" on public.book_queries for update using (owner = auth.uid()) with check (owner = auth.uid());
create policy "owner clears queries" on public.book_queries for delete using (owner = auth.uid());
revoke all on public.book_queries from anon, authenticated;
grant select, insert, delete on public.book_queries to authenticated;
grant update (status, resolved_at, resolved_by) on public.book_queries to authenticated;
grant select, insert, update, delete on public.book_queries to service_role;
