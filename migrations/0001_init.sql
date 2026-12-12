-- WipeGripe notes: ciphertext only. Keys live in link fragments (client-side),
-- never reach this table. Expiry enforced lazily on read + opportunistic
-- cleanup on write; no cron needed.
CREATE TABLE IF NOT EXISTS notes (
  id TEXT PRIMARY KEY,
  ciphertext TEXT NOT NULL,
  iv TEXT NOT NULL,
  burn_after_read INTEGER NOT NULL DEFAULT 0,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notes_expires ON notes(expires_at);

CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  reset_at TEXT NOT NULL
);
