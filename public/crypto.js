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

export async function openNote({ ciphertext, iv, keyFragment }) {
  const key = await crypto.subtle.importKey("raw", b64urlDecode(keyFragment), { name: "AES-GCM" }, false, ["decrypt"]);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64urlDecode(iv) },
    key,
    b64urlDecode(ciphertext)
  );
  return new TextDecoder().decode(plain);
}
