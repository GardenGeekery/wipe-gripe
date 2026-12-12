// Client-side note crypto: AES-GCM-256. The key is generated per note,
// exported raw into the link fragment (#k=…), and never leaves the browser
// except inside that fragment (URL fragments are not sent to servers).
// The server stores ciphertext + IV only. Works in browsers and Node 19+.

export function b64urlEncode(bytes) {
  let s = "";
  const arr = new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) s += String.fromCharCode(arr[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function b64urlDecode(text) {
  const b64 = String(text).replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function sealNote(plaintext) {
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(plaintext));
  const rawKey = await crypto.subtle.exportKey("raw", key);
  return {
    ciphertext: b64urlEncode(new Uint8Array(ct)),
    iv: b64urlEncode(iv),
    keyFragment: b64urlEncode(new Uint8Array(rawKey)),
  };
}

// --- Optional password protection ---
// The per-note AES key is wrapped with a PBKDF2-derived KEK. The server
// stores only ciphertext + wrapped key + salt; the password never leaves
// the browser. Link fragments for password notes carry just "#k=pwd".
const PBKDF2_ITERATIONS = 210000;
async function deriveKek(password, saltBytes) {
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltBytes, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
}
export async function sealWithPassword(plaintext, password) {
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(plaintext));
  const rawKey = new Uint8Array(await crypto.subtle.exportKey("raw", key));
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const kek = await deriveKek(password, salt);
  const wrapIv = crypto.getRandomValues(new Uint8Array(12));
  const wrapped = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: wrapIv }, kek, rawKey));
  const combined = new Uint8Array(wrapIv.length + wrapped.length);
  combined.set(wrapIv, 0);
  combined.set(wrapped, wrapIv.length);
  return {
    ciphertext: b64urlEncode(new Uint8Array(ct)),
    iv: b64urlEncode(iv),
    wrappedKey: b64urlEncode(combined),
    kdfSalt: b64urlEncode(salt),
  };
}
export async function openWithPassword({ ciphertext, iv, wrappedKey, kdfSalt, password }) {
  const kek = await deriveKek(password, b64urlDecode(kdfSalt));
  const combined = b64urlDecode(wrappedKey);
  const wrapIv = combined.slice(0, 12);
  const wrapped = combined.slice(12);
  const rawKey = await crypto.subtle.decrypt({ name: "AES-GCM", iv: wrapIv }, kek, wrapped);
  const key = await crypto.subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["decrypt"]);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64urlDecode(iv) }, key, b64urlDecode(ciphertext));
  return new TextDecoder().decode(plain);
}

export async function openNote({ ciphertext, iv, keyFragment }) {
  const key = await crypto.subtle.importKey("raw", b64urlDecode(keyFragment), { name: "AES-GCM" }, false, ["decrypt"]);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64urlDecode(iv) },
    key,
    b64urlDecode(ciphertext)
  );
  return new TextDecoder().decode(plain);
}
