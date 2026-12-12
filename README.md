# WipeGripe

Write it. Seal it. Wipe it. Ephemeral notes encrypted in your browser (AES-GCM-256), shared as a link, and destroyed after reading or at expiry. The server stores ciphertext only — keys live in link fragments.

Live at https://wipe.gripe

## Security model

- Per-note AES-GCM key generated client-side; exported into the link fragment (`#k=…`), never sent to the server.
- Optional password mode: the note key is wrapped with a PBKDF2-SHA256-derived KEK (210k iterations). Password notes expire instead of burning (the server cannot verify passwords, so it cannot atomically burn on correct-password reads).
- Burn-after-reading is claimed with a single `DELETE … RETURNING` statement: exactly one concurrent reader wins.
- Notes expire (max 7 days), enforced on read; expired rows are cleaned up opportunistically on writes.
- Writes rate-limited (30/hour per IP+UA fingerprint hash); reads rate-limited (300/hour).
- Honest limit: anyone holding the full link can read until burn/expiry. Fragments are not sent to servers, but link intermediaries (chat logs, screenshots) can leak them — share privately.

## API (for developers)

Base: `https://wipe.gripe`

- `POST /api/notes` — body `{ciphertext, iv, burnAfterRead?, ttlHours?, wrappedKey?, kdfSalt?}` where ciphertext/iv are base64url AES-GCM output produced client-side (see `public/crypto.js`). Returns `{ok, id, expiresAt}` (201). Limits: ciphertext ≤ 24,000 chars, TTL clamped to 1h–7d.
- `GET /api/notes/:id` — returns `{ciphertext, iv, burnAfterRead, expiresAt, wrappedKey?, kdfSalt?}`. Burn notes are deleted by the read itself. 404 for unknown/expired/burned.
- `GET /api/health` — `{ok: true, service: "wipe-gripe"}`.

Encrypting with the exact client scheme (WebCrypto): generate AES-GCM-256 key (extractable), random 12-byte IV, encrypt UTF-8 plaintext, export raw key → fragment. Password variant: PBKDF2-SHA256 (210k, 16-byte salt) → AES-GCM wrap of the raw key with its own IV prefix.

## Stack

Cloudflare Worker + D1 + static assets. No accounts, no tracking.

## Tests

`npm test` — crypto roundtrips, burn/expiry flows, password wrap, TTL clamp, rate-limit shapes (in-memory D1 fake).
