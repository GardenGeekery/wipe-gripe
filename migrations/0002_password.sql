-- Session 24: optional password wrapping. wrapped_key = AES-GCM(KEK, rawNoteKey)
-- with the wrap IV prefixed; kdf_salt feeds PBKDF2-SHA256 (210k iterations).
-- NULL for link-key-only notes.
ALTER TABLE notes ADD COLUMN wrapped_key TEXT;
ALTER TABLE notes ADD COLUMN kdf_salt TEXT;
