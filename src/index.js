// WipeGripe Worker: stores client-encrypted notes (ciphertext only) with
// expiry + optional burn-after-read. The decryption key is carried in the
// link fragment (#k=…) and never reaches this server.

const SECURITY_HEADERS = {
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "x-frame-options": "DENY",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "content-security-policy":
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-src 'none'; media-src 'self' blob:; worker-src 'self' blob:; manifest-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
};
const MAX_CT_CHARS = 24000; // ~4-5k chars of text after encryption+base64 overhead
const MAX_TTL_HOURS = 168; // 7 days hard cap

function json(data, status = 200) {
  const headers = new Headers(SECURITY_HEADERS);
  headers.set("content-type", "application/json; charset=utf-8");
  return new Response(JSON.stringify(data), { status, headers });
}
function fail(status, message, code) {
  return json({ error: message, code }, status);
}
async function sha256Hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function ipHash(request) {
  const ip = request.headers.get("cf-connecting-ip") || request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "unknown";
  const ua = request.headers.get("user-agent") || "";
  const day = new Date().toISOString().slice(0, 10);
  return sha256Hex(`wipegripe:${day}:${ip}|${ua}`);
}
async function hitLimit(db, key, limit, windowMs) {
  const now = Date.now();
  const nowIso = new Date(now).toISOString();
  const resetIso = new Date(now + windowMs).toISOString();
  await db.prepare(
    `INSERT INTO rate_limits (key, count, reset_at) VALUES (?, 1, ?)
     ON CONFLICT(key) DO UPDATE SET
       count = CASE WHEN rate_limits.reset_at <= ? THEN 1 ELSE rate_limits.count + 1 END,
       reset_at = CASE WHEN rate_limits.reset_at <= ? THEN ? ELSE rate_limits.reset_at END`
  ).bind(key, resetIso, nowIso, nowIso, resetIso).run();
  const row = await db.prepare("SELECT count FROM rate_limits WHERE key = ?").bind(key).first();
  return !row || row.count <= limit;
}
function randomId() {
  const bytes = crypto.getRandomValues(new Uint8Array(12));
  return [...bytes].map((b) => b.toString(36).padStart(2, "0")).join("").slice(0, 16).replace(/[^a-z0-9]/g, "a");
}
const B64_RE = /^[A-Za-z0-9+/=_-]+$/;

async function cleanupExpired(db) {
  try {
    // IN-subselect form: plain DELETE ... LIMIT is not available on D1.
    await db.prepare("DELETE FROM notes WHERE id IN (SELECT id FROM notes WHERE expires_at <= ? LIMIT 200)")
      .bind(new Date().toISOString()).run();
  } catch {}
}

export async function createNote(request, env) {
  let body;
  try { body = await request.json(); } catch { return fail(400, "Invalid JSON body.", "INVALID_JSON"); }
  const ct = String(body.ciphertext || "");
  const iv = String(body.iv || "");
  if (!ct || ct.length > MAX_CT_CHARS || !B64_RE.test(ct)) {
    return fail(400, "That note is empty or too large to seal.", "INVALID_NOTE");
  }
  if (!iv || iv.length > 64 || !B64_RE.test(iv)) {
    return fail(400, "Missing encryption IV.", "INVALID_NOTE");
  }
  // Optional password wrapping: wrappedKey (AES-GCM of the note key under a
  // PBKDF2-derived KEK, iv-prefixed) + kdfSalt. Password notes never burn on
  // fetch (the client can't prove a correct password to the server), so the
  // burn flag is forced off when a wrapped key is present.
  const wrappedKey = typeof body.wrappedKey === "string" && body.wrappedKey.length > 0 && body.wrappedKey.length <= 4096 && B64_RE.test(body.wrappedKey) ? body.wrappedKey : null;
  const kdfSalt = typeof body.kdfSalt === "string" && body.kdfSalt.length > 0 && body.kdfSalt.length <= 128 && B64_RE.test(body.kdfSalt) ? body.kdfSalt : null;
  const burn = body.burnAfterRead === true && !wrappedKey ? 1 : 0;
  const ttlHours = Math.min(MAX_TTL_HOURS, Math.max(1, Math.floor(Number(body.ttlHours) || 24)));
  const vh = await ipHash(request);
  if (!(await hitLimit(env.DB, `post:${vh}`, 30, 3600 * 1000))) {
    return fail(429, "You're sealing a lot of notes — give it a little while.", "RATE_LIMITED");
  }
  await cleanupExpired(env.DB);
  const id = randomId();
  const now = Date.now();
  const expiresAt = new Date(now + ttlHours * 3600 * 1000).toISOString();
  await env.DB.prepare(
    "INSERT INTO notes (id, ciphertext, iv, burn_after_read, expires_at, created_at, wrapped_key, kdf_salt) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
  ).bind(id, ct, iv, burn, expiresAt, new Date(now).toISOString(), wrappedKey, kdfSalt).run();
  return json({ ok: true, id, expiresAt }, 201);
}

// Non-consuming peek: returns mode/expiry metadata WITHOUT claiming the note
// (and never returns ciphertext or key material). The read page uses this to
// warn before a burn-after-read fetch destroys the note.
export async function peekNote(request, env, id) {
  if (!/^[A-Za-z0-9_-]{6,32}$/.test(id)) return fail(404, "That note doesn't exist (or already self-destructed).", "NOT_FOUND");
  const vh = await ipHash(request);
  if (!(await hitLimit(env.DB, `peek:${vh}`, 300, 3600 * 1000))) {
    return fail(429, "Too many checks — give it a little while.", "RATE_LIMITED");
  }
  const row = await env.DB.prepare(
    "SELECT burn_after_read, expires_at, wrapped_key FROM notes WHERE id = ?"
  ).bind(id).first();
  if (!row) return fail(404, "That note doesn't exist (or already self-destructed).", "NOT_FOUND");
  if (Date.parse(row.expires_at) <= Date.now()) {
    await env.DB.prepare("DELETE FROM notes WHERE id = ?").bind(id).run();
    return fail(404, "That note has expired and been wiped.", "NOT_FOUND");
  }
  return json({ ok: true, exists: true, burnAfterRead: row.burn_after_read === 1, hasPassword: Boolean(row.wrapped_key), expiresAt: row.expires_at });
}

export async function readNote(request, env, id) {
  if (!/^[A-Za-z0-9_-]{6,32}$/.test(id)) return fail(404, "That note doesn't exist (or already self-destructed).", "NOT_FOUND");
  const vh = await ipHash(request);
  if (!(await hitLimit(env.DB, `read:${vh}`, 300, 3600 * 1000))) {
    return fail(429, "Too many reads — give it a little while.", "RATE_LIMITED");
  }
  const nowIso = new Date().toISOString();
  // Peek to learn the note's mode (expiry + burn flag). For burn notes the
  // authoritative claim is the single DELETE ... RETURNING below: exactly
  // one concurrent reader can win it, closing the SELECT-then-DELETE race.
  const row = await env.DB.prepare(
    "SELECT ciphertext, iv, burn_after_read, expires_at, wrapped_key, kdf_salt FROM notes WHERE id = ?"
  ).bind(id).first();
  if (!row) return fail(404, "That note doesn't exist (or already self-destructed).", "NOT_FOUND");
  if (Date.parse(row.expires_at) <= Date.now()) {
    await env.DB.prepare("DELETE FROM notes WHERE id = ?").bind(id).run();
    return fail(404, "That note has expired and been wiped.", "NOT_FOUND");
  }
  if (row.burn_after_read === 1) {
    const claimed = await env.DB.prepare(
      "DELETE FROM notes WHERE id = ? AND expires_at > ? RETURNING ciphertext, iv, expires_at"
    ).bind(id, nowIso).all();
    const won = claimed.results?.[0];
    if (!won) return fail(404, "That note doesn't exist (or already self-destructed).", "NOT_FOUND");
    return json({ ok: true, ciphertext: won.ciphertext, iv: won.iv, burnAfterRead: true, expiresAt: won.expires_at });
  }
  return json({
    ok: true,
    ciphertext: row.ciphertext,
    iv: row.iv,
    burnAfterRead: false,
    expiresAt: row.expires_at,
    ...(row.wrapped_key ? { wrappedKey: row.wrapped_key, kdfSalt: row.kdf_salt } : {}),
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      const createMatch = url.pathname === "/api/notes" && request.method === "POST";
      if (createMatch) return await createNote(request, env);
      const metaMatch = /^\/api\/notes\/([A-Za-z0-9_-]+)\/meta$/.exec(url.pathname);
      if (metaMatch && request.method === "GET") return await peekNote(request, env, decodeURIComponent(metaMatch[1]));
      const readMatch = /^\/api\/notes\/([A-Za-z0-9_-]+)$/.exec(url.pathname);
      if (readMatch && request.method === "GET") return await readNote(request, env, decodeURIComponent(readMatch[1]));
      if (url.pathname === "/api/health" && request.method === "GET") return json({ ok: true, service: "wipe-gripe" });

      if (!url.pathname.startsWith("/api/")) {
        if (!env.ASSETS) return json({ error: "Not found", code: "NOT_FOUND" }, 404);
        let assetRes = await env.ASSETS.fetch(request);
        // Extensionless app routes (/n/:id) miss in assets; fall back to the
        // SPA shell via "/" — fetching "/index.html" itself 307-redirects to
        // "/" in Workers Assets, which would lose the shell.
        if ((assetRes.status === 404 || assetRes.status === 307 || assetRes.status === 308) && request.method === "GET" && !url.pathname.includes(".")) {
          assetRes = await env.ASSETS.fetch(new Request(new URL("/", url.origin), request));
        }
        const headers = new Headers(assetRes.headers);
        for (const [k, v] of Object.entries(SECURITY_HEADERS)) headers.set(k, v);
        return new Response(assetRes.body, { status: assetRes.status, statusText: assetRes.statusText, headers });
      }
      return fail(404, "Not found.", "NOT_FOUND");
    } catch (e) {
      console.error("wipe-gripe error", e);
      return fail(500, "Internal server error.", "INTERNAL");
    }
  },
};
