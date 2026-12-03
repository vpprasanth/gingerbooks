// GingerBooks: guest logins (view-only) and member logins (each app user's own cloud login).
// Who may call it:
//  * the owner cloud account that holds the books, or
//  * a member login whose app user is active. Guest actions need an Admin user; member-enrol needs the user's own password.
// Member logins use a made-up address that never receives mail; the person only ever types their GingerBooks user name.
import { createClient } from "npm:@supabase/supabase-js@2";
const cors = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type", "Access-Control-Allow-Methods": "POST, OPTIONS" };
const j = (b: unknown, s = 200) => new Response(JSON.stringify(b), { status: s, headers: { ...cors, "Content-Type": "application/json" } });
const opt = { auth: { persistSession: false, autoRefreshToken: false } };
// Must match memberEmail() in GingerBooks.html.
const MDOMAIN = "members.gingerbooks.invalid";
const memberEmail = (user: string) => String(user).trim().toLowerCase().replace(/[^a-z0-9_]/g, (c) => "-" + c.charCodeAt(0) + "-") + "@" + MDOMAIN;
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64 = (u: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(u)));
// Same password hash as the app (PBKDF2, SHA-256, 150000 rounds).
async function appHash(pw: string, salt: string) {
  const k = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveBits"]);
  return b64(await crypto.subtle.deriveBits({ name: "PBKDF2", salt: unb64(salt), iterations: 150000, hash: "SHA-256" }, k, 256));
}
type AppUser = { id: string; user: string; full?: string; role?: string; active?: boolean; salt?: string; hash?: string };
Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  try {
    const url = Deno.env.get("SUPABASE_URL")!;
    const service = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
    const anon = Deno.env.get("SUPABASE_ANON_KEY") || req.headers.get("apikey") || "";
    const auth = req.headers.get("Authorization") || "";
    const tok = auth.replace(/^Bearer\s+/i, "");
    if (!tok) return j({ error: "Please sign in to cloud sync first.", code: "signin" }, 401);
    // The caller's own view of the database (row level security applies), used to decide ownership.
    const me = createClient(url, anon, { ...opt, global: { headers: { Authorization: auth } } });
    const { data: ud, error: ue } = await me.auth.getUser(tok);
    const user = ud?.user;
    if (ue || !user) return j({ error: "Cloud sign-in has expired. Stop syncing and sign in again in Settings → Cloud sync.", code: "signin" }, 401);
    const { data: own, error: oe } = await me.from("books").select("user_id").eq("user_id", user.id).maybeSingle();
    if (oe) return j({ error: "Could not check the books owner: " + oe.message, code: "db" }, 500);
    const admin = createClient(url, service, opt);
    const b = await req.json().catch(() => ({}));
    // Work out whose books these are and what the caller may do.
    let owner = own ? user.id : "";
    let role = own ? "Owner" : "";
    let myAppUser = "";
    if (!own) {
      const { data: mem } = await admin.from("book_members").select("owner, app_user").eq("member", user.id).maybeSingle();
      if (mem) {
        const { data: bk } = await admin.from("books").select("data").eq("user_id", mem.owner).maybeSingle();
        const u = ((bk?.data?.settings?.users || []) as AppUser[]).find((x) => x.id === mem.app_user && x.active !== false);
        if (!u) return j({ error: "Your GingerBooks user is disabled or removed. Ask an administrator.", code: "disabled" }, 403);
        owner = mem.owner; role = u.role === "Admin" ? "Admin" : "Staff"; myAppUser = u.id;
      }
    }
    const loadUsers = async () => {
      const { data: bk, error } = await admin.from("books").select("data").eq("user_id", owner).maybeSingle();
      if (error) throw new Error("Could not read the books: " + error.message);
      return ((bk?.data?.settings?.users || []) as AppUser[]);
    };
    // Member logins: create or update an app user's own cloud login.
    if (owner && b.action === "member-enrol") {
      const users = await loadUsers();
      const u = users.find((x) => x.id === b.appUserId);
      if (!u) return j({ error: "That user is not in the cloud copy of the books yet. Wait for sync and try again.", code: "wait" }, 409);
      if (u.active === false) return j({ error: u.user + " is disabled, so they get no cloud login.", code: "disabled" }, 403);
      const pw = b.password === undefined ? null : String(b.password);
      if (pw !== null) {
        if (!u.salt || !u.hash || (await appHash(pw, u.salt)) !== u.hash) return j({ error: "The password does not match the cloud copy of the books yet. Wait for sync and try again.", code: "wait" }, 409);
      } else if (!(role === "Owner" || role === "Admin" || myAppUser === u.id)) {
        return j({ error: "Only an administrator can do this." }, 403);
      }
      const email = memberEmail(u.user);
      const meta = { role: "member", name: u.full || u.user, display_name: (u.full || u.user) + " (GingerBooks " + u.user + ")" };
      const { data: link } = await admin.from("book_members").select("member").eq("owner", owner).eq("app_user", u.id).maybeSingle();
      let mid = link?.member as string | undefined;
      if (mid) {
        const upd: Record<string, unknown> = { email, email_confirm: true, user_metadata: meta };
        if (pw !== null) upd.password = pw;
        const { error } = await admin.auth.admin.updateUserById(mid, upd);
        if (error && !/not found/i.test(error.message)) return j({ error: error.message }, 400);
        if (error) { await admin.from("book_members").delete().eq("member", mid); mid = undefined; }
      }
      if (!mid) {
        if (pw === null) return j({ ok: true, none: true });
        const { data: c, error } = await admin.auth.admin.createUser({ email, password: pw, email_confirm: true, user_metadata: meta });
        if (error) {
          // A login with that address may be left over (for example after a rename back). Reuse it only if it holds nothing else.
          let ex: { id: string } | undefined;
          for (let page = 1; page <= 20 && !ex; page++) {
            const { data: list } = await admin.auth.admin.listUsers({ page, perPage: 1000 });
            ex = list?.users.find((x) => (x.email || "").toLowerCase() === email);
            if (!list || list.users.length < 1000) break;
          }
          if (!ex) return j({ error: "Could not create the cloud login: " + error.message }, 400);
          const { data: hb } = await admin.from("books").select("user_id").eq("user_id", ex.id).maybeSingle();
          const { data: hg } = await admin.from("book_guests").select("id").eq("guest", ex.id).limit(1);
          const { data: hm } = await admin.from("book_members").select("app_user").eq("member", ex.id).maybeSingle();
          if (hb || (hg && hg.length) || (hm && hm.app_user !== u.id)) return j({ error: "The cloud login " + email + " is already used for something else." }, 400);
          const { error: ue2 } = await admin.auth.admin.updateUserById(ex.id, { password: pw, email_confirm: true, user_metadata: meta });
          if (ue2) return j({ error: ue2.message }, 400);
          mid = ex.id;
        } else mid = c.user!.id;
        const { error: ie } = await admin.from("book_members").upsert({ member: mid, owner, app_user: u.id }, { onConflict: "member" });
        if (ie) return j({ error: "Could not link the cloud login: " + ie.message, code: "db" }, 500);
      }
      return j({ ok: true, email });
    }
    // Member logins: remove the cloud login of a deleted app user (Admins only).
    if (owner && b.action === "member-drop") {
      if (!(role === "Owner" || role === "Admin")) return j({ error: "Only an administrator can do this." }, 403);
      const { data: link } = await admin.from("book_members").select("member").eq("owner", owner).eq("app_user", String(b.appUserId || "")).maybeSingle();
      if (!link) return j({ ok: true });
      if (link.member === user.id) return j({ error: "You cannot remove your own cloud login." }, 400);
      await admin.from("book_members").delete().eq("member", link.member);
      await admin.auth.admin.deleteUser(link.member);
      return j({ ok: true });
    }
    if (owner && !(role === "Owner" || role === "Admin")) {
      const why = "Only an administrator can manage guests.";
      if (b.action === "whoami") return j({ email: user.email, owner: false, member: true, role, why, fix: "" });
      return j({ error: why, code: "staff" }, 403);
    }
    if (!owner) {
      const { data: asGuest } = await admin.from("book_guests").select("id").eq("guest", user.id).limit(1);
      const isGuest = !!(asGuest && asGuest.length);
      const why = isGuest
        ? `This device is signed in to cloud sync as ${user.email}, which is a guest login of the books. A guest login cannot hold books or manage guests.`
        : `This device is signed in to cloud sync as ${user.email}, which has no books saved in the cloud yet.`;
      const fix = "In Settings → Cloud sync, press \"Stop syncing on this device\", then sign in with the books' main cloud email (the one used on the other devices). Any Admin can then manage guests.";
      if (b.action === "whoami") return j({ email: user.email, owner: false, guest: isGuest, why, fix });
      return j({ error: why + " " + fix, code: isGuest ? "guest" : "nobooks" }, 403);
    }
    if (b.action === "whoami") return j({ email: user.email, owner: true, member: role !== "Owner", role });
    if (b.action === "create" || b.action === "reset") {
      const email = String(b.email || "").trim().toLowerCase();
      const pw = String(b.password || "");
      if (!/^\S+@\S+\.\S+$/.test(email) || pw.length < 8) return j({ error: "A valid email and an 8+ character password are needed." }, 400);
      if (email === (user.email || "").toLowerCase()) return j({ error: "That is the books' own cloud email. Use a different email for the guest." }, 400);
      if (email.endsWith("@" + MDOMAIN)) return j({ error: "Use the guest's real email address." }, 400);
      let ex: { id: string } | undefined;
      for (let page = 1; page <= 20 && !ex; page++) {
        const { data: list, error: le } = await admin.auth.admin.listUsers({ page, perPage: 1000 });
        if (le) return j({ error: "Could not read cloud logins: " + le.message, code: "db" }, 500);
        ex = list.users.find((u) => (u.email || "").toLowerCase() === email);
        if (list.users.length < 1000) break;
      }
      let gid: string;
      if (ex) {
        const { data: hb, error: he } = await admin.from("books").select("user_id").eq("user_id", ex.id).maybeSingle();
        if (he) return j({ error: "Could not check that email: " + he.message, code: "db" }, 500);
        if (hb) return j({ error: "That email already holds its own books in the cloud, so it cannot be a guest. Use another email for the guest." }, 400);
        const { data: hm } = await admin.from("book_members").select("member").eq("member", ex.id).maybeSingle();
        if (hm) return j({ error: "That email is a member login of the books, so it cannot be a guest." }, 400);
        const { error } = await admin.auth.admin.updateUserById(ex.id, { password: pw, email_confirm: true });
        if (error) return j({ error: error.message }, 400);
        gid = ex.id;
      } else {
        if (b.action === "reset") return j({ error: "Guest not found." }, 404);
        const { data: c, error } = await admin.auth.admin.createUser({ email, password: pw, email_confirm: true, user_metadata: { role: "guest" } });
        if (error) return j({ error: error.message }, 400);
        gid = c.user!.id;
      }
      const row: Record<string, unknown> = { owner, guest: gid, email, name: b.name || null };
      if (b.action === "create") row.expires_at = new Date(Date.now() + Math.min(Math.max(parseInt(b.days) || 30, 1), 366) * 864e5).toISOString();
      if (b.fyFrom !== undefined) { row.fy_from = b.fyFrom || null; row.fy_to = b.fyTo || null; }
      const { error: e2 } = await admin.from("book_guests").upsert(row, { onConflict: "owner,guest" });
      if (e2) return j({ error: e2.message }, 400);
      return j({ ok: true, guest: gid });
    }
    if (b.action === "delete") {
      const { data: g, error: ge } = await admin.from("book_guests").select("guest").eq("owner", owner).eq("id", b.id).maybeSingle();
      if (ge) return j({ error: ge.message, code: "db" }, 500);
      if (!g) return j({ error: "Guest not found." }, 404);
      const { error: de } = await admin.from("book_guests").delete().eq("id", b.id);
      if (de) return j({ error: de.message, code: "db" }, 500);
      const { data: others } = await admin.from("book_guests").select("id").eq("guest", g.guest);
      const { data: hb } = await admin.from("books").select("user_id").eq("user_id", g.guest).maybeSingle();
      if ((!others || !others.length) && !hb) await admin.auth.admin.deleteUser(g.guest);
      return j({ ok: true });
    }
    return j({ error: "Unknown action." }, 400);
  } catch (e) {
    return j({ error: String((e as Error)?.message || e) }, 500);
  }
});
