import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sealNote, openNote, sealWithPassword, openWithPassword } from '../public/crypto.js';
import { createNote, readNote, peekNote } from '../src/index.js';

test('crypto roundtrip preserves unicode text', async () => {
  const sealed = await sealNote('Rant: the printer ate my TPS report. Again. 🔥');
  assert.ok(sealed.ciphertext.length > 10);
  assert.ok(!sealed.ciphertext.includes('TPS'));
  const opened = await openNote(sealed);
  assert.equal(opened, 'Rant: the printer ate my TPS report. Again. 🔥');
});

test('wrong key cannot decrypt', async () => {
  const a = await sealNote('secret gripe');
  const b = await sealNote('decoy');
  await assert.rejects(() => openNote({ ciphertext: a.ciphertext, iv: a.iv, keyFragment: b.keyFragment }));
});

// Minimal in-memory D1 fake covering the SQL shapes in src/index.js.
function fakeDb() {
  const notes = new Map();
  const limits = new Map();
  return {
    notes,
    prepare(sql) {
      let args = [];
      const stmt = {
        bind(...a) { args = a; return stmt; },
        async first() {
          if (sql.includes('SELECT count FROM rate_limits')) {
            const row = limits.get(args[0]);
            return row ? { count: row.count } : null;
          }
          if (sql.includes('SELECT') && sql.includes('FROM notes WHERE id')) {
            const row = notes.get(args[0]);
            return row ? { ...row } : null;
          }
          return null;
        },
        async all() {
          // Atomic burn claim: DELETE ... RETURNING removes + returns the row.
          if (sql.includes('DELETE FROM notes') && sql.includes('RETURNING')) {
            const [id, nowIso] = args;
            const row = notes.get(id);
            if (!row || row.expires_at <= nowIso) return { results: [] };
            notes.delete(id);
            return { results: [{ ciphertext: row.ciphertext, iv: row.iv, expires_at: row.expires_at }] };
          }
          return { results: [] };
        },
        async run() {
          if (sql.includes('INSERT INTO rate_limits')) {
            const [key, resetIso] = args;
            const row = limits.get(key);
            if (!row || row.reset_at <= new Date().toISOString()) limits.set(key, { count: 1, reset_at: resetIso });
            else row.count += 1;
            return { success: true };
          }
          if (sql.includes('DELETE FROM notes WHERE expires_at')) {
            for (const [id, row] of notes) if (row.expires_at <= args[0]) notes.delete(id);
            return { success: true };
          }
          if (sql.includes('INSERT INTO notes')) {
            const [id, ciphertext, iv, burn_after_read, expires_at, created_at, wrapped_key, kdf_salt] = args;
            notes.set(id, { ciphertext, iv, burn_after_read, expires_at, created_at, wrapped_key: wrapped_key ?? null, kdf_salt: kdf_salt ?? null });
            return { success: true };
          }
          if (sql.includes('DELETE FROM notes WHERE id')) { notes.delete(args[0]); return { success: true }; }
          return { success: true };
        }
      };
      return stmt;
    }
  };
}
const postReq = (body) => new Request('https://wipe.gripe/api/notes', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
const getReq = () => new Request('https://wipe.gripe/api/notes/x');

test('create → read twice (no burn) works and stays encrypted at rest', async () => {
  const db = fakeDb();
  const sealed = await sealNote('meet me at the usual place');
  const created = await createNote(postReq({ ciphertext: sealed.ciphertext, iv: sealed.iv, burnAfterRead: false, ttlHours: 24 }), { DB: db });
  assert.equal(created.status, 201);
  const { id } = await created.json();
  assert.ok(id);
  const stored = db.notes.get(id);
  assert.ok(!stored.ciphertext.includes('meet me'));
  const r1 = await readNote(getReq(), { DB: db }, id);
  assert.equal(r1.status, 200);
  const j1 = await r1.json();
  assert.equal(j1.ciphertext, sealed.ciphertext);
  assert.equal(await openNote({ ciphertext: j1.ciphertext, iv: j1.iv, keyFragment: sealed.keyFragment }), 'meet me at the usual place');
  const r2 = await readNote(getReq(), { DB: db }, id);
  assert.equal(r2.status, 200);
});

test('burn-after-read destroys the note after first read', async () => {
  const db = fakeDb();
  const sealed = await sealNote('read me once');
  const created = await createNote(postReq({ ciphertext: sealed.ciphertext, iv: sealed.iv, burnAfterRead: true, ttlHours: 24 }), { DB: db });
  const { id } = await created.json();
  assert.equal((await readNote(getReq(), { DB: db }, id)).status, 200);
  assert.equal((await readNote(getReq(), { DB: db }, id)).status, 404);
  assert.equal(db.notes.size, 0);
});

test('expired notes are refused and deleted', async () => {
  const db = fakeDb();
  db.notes.set('old-note-1', { ciphertext: 'AAAA', iv: 'BBBB', burn_after_read: 0, expires_at: '2000-01-01T00:00:00.000Z', created_at: '2000-01-01T00:00:00.000Z' });
  const r = await readNote(getReq(), { DB: db }, 'old-note-1');
  assert.equal(r.status, 404);
  assert.equal(db.notes.size, 0);
});

test('password wrap roundtrip; wrong password rejected', async () => {
  const sealed = await sealWithPassword('the vault code is 1234', 'correct horse battery');
  assert.equal(await openWithPassword({ ...sealed, password: 'correct horse battery' }), 'the vault code is 1234');
  await assert.rejects(() => openWithPassword({ ...sealed, password: 'wrong guess' }));
});

test('password notes: created without burn, readable repeatedly until expiry', async () => {
  const db = fakeDb();
  const sealed = await sealWithPassword('vault code inside', 'hunter22');
  const created = await createNote(postReq({ ciphertext: sealed.ciphertext, iv: sealed.iv, wrappedKey: sealed.wrappedKey, kdfSalt: sealed.kdfSalt, burnAfterRead: true, ttlHours: 24 }), { DB: db });
  assert.equal(created.status, 201);
  const { id } = await created.json();
  // Burn flag forced off for password notes (server cannot verify passwords).
  assert.equal(db.notes.get(id).burn_after_read, 0);
  const r1 = await readNote(getReq(), { DB: db }, id);
  assert.equal(r1.status, 200);
  const j1 = await r1.json();
  assert.equal(j1.burnAfterRead, false);
  assert.equal(j1.wrappedKey, sealed.wrappedKey);
  assert.equal(await openWithPassword({ ciphertext: j1.ciphertext, iv: j1.iv, wrappedKey: j1.wrappedKey, kdfSalt: j1.kdfSalt, password: 'hunter22' }), 'vault code inside');
  assert.equal((await readNote(getReq(), { DB: db }, id)).status, 200); // still there (no burn)
});

test('concurrent burn reads: exactly one wins', async () => {
  const db = fakeDb();
  const sealed = await sealNote('only once');
  const created = await createNote(postReq({ ciphertext: sealed.ciphertext, iv: sealed.iv, burnAfterRead: true, ttlHours: 24 }), { DB: db });
  const { id } = await created.json();
  const [a, b] = await Promise.all([readNote(getReq(), { DB: db }, id), readNote(getReq(), { DB: db }, id)]);
  const statuses = [a.status, b.status].sort();
  assert.deepEqual(statuses, [200, 404]);
});

test('peek reports burn/password mode without consuming the note', async () => {
  const db = fakeDb();
  const sealed = await sealNote('peek me');
  const created = await createNote(postReq({ ciphertext: sealed.ciphertext, iv: sealed.iv, burnAfterRead: true, ttlHours: 24 }), { DB: db });
  const { id } = await created.json();
  const peek = await peekNote(getReq(), { DB: db }, id);
  assert.equal(peek.status, 200);
  const pj = await peek.json();
  assert.equal(pj.burnAfterRead, true);
  assert.equal(pj.hasPassword, false);
  assert.equal(pj.ciphertext, undefined, 'peek must never return ciphertext');
  assert.equal(db.notes.has(id), true, 'peek must not consume the note');
  // The real read still works exactly once afterwards.
  assert.equal((await readNote(getReq(), { DB: db }, id)).status, 200);
  assert.equal((await peekNote(getReq(), { DB: db }, id)).status, 404);
});

test('peek on password note reports hasPassword and no burn; missing/expired 404', async () => {
  const db = fakeDb();
  const sealed = await sealWithPassword('vault', 'hunter22');
  const created = await createNote(postReq({ ciphertext: sealed.ciphertext, iv: sealed.iv, wrappedKey: sealed.wrappedKey, kdfSalt: sealed.kdfSalt, ttlHours: 24 }), { DB: db });
  const { id } = await created.json();
  const pj = await (await peekNote(getReq(), { DB: db }, id)).json();
  assert.equal(pj.hasPassword, true);
  assert.equal(pj.burnAfterRead, false);
  assert.equal(pj.wrappedKey, undefined, 'peek must not leak wrapped key material');
  assert.equal((await peekNote(getReq(), { DB: db }, 'missing1')).status, 404);
  db.notes.set('old-note-2', { ciphertext: 'AAAA', iv: 'BBBB', burn_after_read: 1, expires_at: '2000-01-01T00:00:00.000Z', created_at: '2000-01-01T00:00:00.000Z', wrapped_key: null, kdf_salt: null });
  assert.equal((await peekNote(getReq(), { DB: db }, 'old-note-2')).status, 404);
  assert.equal(db.notes.has('old-note-2'), false, 'expired peek cleans up');
});

test('validation: oversize/garbage ciphertext and ttl clamp', async () => {
  const db = fakeDb();
  const big = await createNote(postReq({ ciphertext: 'A'.repeat(30000), iv: 'AAAA', ttlHours: 24 }), { DB: db });
  assert.equal(big.status, 400);
  const garbage = await createNote(postReq({ ciphertext: 'not base64!!<>', iv: 'AAAA', ttlHours: 24 }), { DB: db });
  assert.equal(garbage.status, 400);
  const sealed = await sealNote('clamp check');
  const clamped = await createNote(postReq({ ciphertext: sealed.ciphertext, iv: sealed.iv, ttlHours: 99999 }), { DB: db });
  assert.equal(clamped.status, 201);
  const { expiresAt } = await clamped.json();
  const deltaH = (Date.parse(expiresAt) - Date.now()) / 3600000;
  assert.ok(deltaH <= 168.5 && deltaH > 167, `ttl clamped to 7d, got ${deltaH}h`);
});
