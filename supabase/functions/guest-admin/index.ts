// GingerBooks: create, reset and remove view-only guest logins.
// Who may call it: the cloud account that holds the books (the email every device signs in to cloud sync with).
// Inside the app, every Admin user (not only the super admin) reaches this through Settings; the app decides that.
import { createClient } from "npm:@supabase/supabase-js@2";
const cors = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type", "Access-Control-Allow-Methods": "POST, OPTIONS" };
const j = (b: unknown, s = 200) => new Response(JSON.stringify(b), { status: s, headers: { ...cors, "Content-Type": "application/json" } });
const opt = { auth: { persistSession: false, autoRefreshToken: false } };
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
    if (!own) {
      const { data: asGuest } = await admin.from("book_guests").select("id").eq("guest", user.id).limit(1);
      const isGuest = !!(asGuest && asGuest.length);
      const why = isGuest
        ? `This device is signed in to cloud sync as ${user.email}, which is a guest login of the books. A guest login cannot hold books or manage guests.`
        : `This device is signed in to cloud sync as ${user.email}, which has no books saved in the cloud yet.`;
      const fix = "In Settings → Cloud sync, press \"Stop syncing on this device\", then sign in with the books' main cloud email (the one used on the other devices). Any Admin can then manage guests.";
      if (b.action === "whoami") return j({ email: user.email, owner: false, guest: isGuest, why, fix });
      return j({ error: why + " " + fix, code: isGuest ? "guest" : "nobooks" }, 403);
    }
    if (b.action === "whoami") return j({ email: user.email, owner: true });
    if (b.action === "create" || b.action === "reset") {
      const email = String(b.email || "").trim().toLowerCase();
      const pw = String(b.password || "");
      if (!/^\S+@\S+\.\S+$/.test(email) || pw.length < 8) return j({ error: "A valid email and an 8+ character password are needed." }, 400);
      if (email === (user.email || "").toLowerCase()) return j({ error: "That is the books' own cloud email. Use a different email for the guest." }, 400);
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
        const { error } = await admin.auth.admin.updateUserById(ex.id, { password: pw, email_confirm: true });
        if (error) return j({ error: error.message }, 400);
        gid = ex.id;
      } else {
        if (b.action === "reset") return j({ error: "Guest not found." }, 404);
        const { data: c, error } = await admin.auth.admin.createUser({ email, password: pw, email_confirm: true, user_metadata: { role: "guest" } });
        if (error) return j({ error: error.message }, 400);
        gid = c.user!.id;
      }
      const row: Record<string, unknown> = { owner: user.id, guest: gid, email, name: b.name || null };
      if (b.action === "create") row.expires_at = new Date(Date.now() + Math.min(Math.max(parseInt(b.days) || 30, 1), 366) * 864e5).toISOString();
      if (b.fyFrom !== undefined) { row.fy_from = b.fyFrom || null; row.fy_to = b.fyTo || null; }
      const { error: e2 } = await admin.from("book_guests").upsert(row, { onConflict: "owner,guest" });
      if (e2) return j({ error: e2.message }, 400);
      return j({ ok: true, guest: gid });
    }
    if (b.action === "delete") {
      const { data: g, error: ge } = await admin.from("book_guests").select("guest").eq("owner", user.id).eq("id", b.id).maybeSingle();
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
