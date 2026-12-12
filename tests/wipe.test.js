import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sealNote, openNote } from '../public/crypto.js';
import { createNote, readNote } from '../src/index.js';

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
          if (sql.includes('SELECT ciphertext, iv, burn_after_read, expires_at FROM notes')) {
            const row = notes.get(args[0]);
            return row ? { ...row } : null;
          }
          return null;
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
            const [id, ciphertext, iv, burn_after_read, expires_at, created_at] = args;
            notes.set(id, { ciphertext, iv, burn_after_read, expires_at, created_at });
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

test('create → read twice (no burn) works and stays encrypted at rest', async () => {
  const db = fakeDb();
  const sealed = await sealNote('meet me at the usual place');
  const created = await createNote(postReq({ ciphertext: sealed.ciphertext, iv: sealed.iv, burnAfterRead: false, ttlHours: 24 }), { DB: db });
  assert.equal(created.status, 201);
  const { id } = await created.json();
  assert.ok(id);
  const stored = db.notes.get(id);
  assert.ok(!stored.ciphertext.includes('meet me'));
  const r1 = await readNote({ DB: db }, id);
  assert.equal(r1.status, 200);
  const j1 = await r1.json();
  assert.equal(j1.ciphertext, sealed.ciphertext);
  assert.equal(await openNote({ ciphertext: j1.ciphertext, iv: j1.iv, keyFragment: sealed.keyFragment }), 'meet me at the usual place');
  const r2 = await readNote({ DB: db }, id);
  assert.equal(r2.status, 200);
});

test('burn-after-read destroys the note after first read', async () => {
  const db = fakeDb();
  const sealed = await sealNote('read me once');
  const created = await createNote(postReq({ ciphertext: sealed.ciphertext, iv: sealed.iv, burnAfterRead: true, ttlHours: 24 }), { DB: db });
  const { id } = await created.json();
  assert.equal((await readNote({ DB: db }, id)).status, 200);
  assert.equal((await readNote({ DB: db }, id)).status, 404);
  assert.equal(db.notes.size, 0);
});

test('expired notes are refused and deleted', async () => {
  const db = fakeDb();
  db.notes.set('old-note-1', { ciphertext: 'AAAA', iv: 'BBBB', burn_after_read: 0, expires_at: '2000-01-01T00:00:00.000Z', created_at: '2000-01-01T00:00:00.000Z' });
  const r = await readNote({ DB: db }, 'old-note-1');
  assert.equal(r.status, 404);
  assert.equal(db.notes.size, 0);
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
