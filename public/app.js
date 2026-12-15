/* WipeGripe frontend: compose → seal (client crypto) → share link; read → decrypt locally. */
import { sealNote, openNote, sealWithPassword, openWithPassword } from "/crypto.js";

const $ = (id) => document.getElementById(id);
const composeView = $("composeView");
const readView = $("readView");
$("year").textContent = new Date().getFullYear();

function showBanner(view, message, kind) {
  const box = view.querySelector("[data-banner]");
  box.textContent = message || "";
  box.className = kind ? "banner " + kind : "banner";
  box.hidden = !message;
}

/* ---------- Compose ---------- */
$("pwdToggle").addEventListener("change", (e) => {
  $("pwdField").hidden = !e.target.checked;
  if (e.target.checked) {
    $("burnToggle").checked = false;
    $("burnToggle").disabled = true;
  } else {
    $("burnToggle").disabled = false;
  }
});

const composeForm = $("composeForm");
composeForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const text = $("noteText").value.trim();
  if (!text) { showBanner(composeView, "Write something first — gripes included.", "error"); return; }
  if (text.length > 5000) { showBanner(composeView, "That's over 5,000 characters — trim it down.", "error"); return; }
  const btn = $("sealBtn");
  btn.disabled = true;
  const old = btn.textContent;
  btn.textContent = "Sealing…";
  const usePassword = $("pwdToggle").checked;
  const password = $("notePassword").value;
  if (usePassword && password.length < 6) {
    showBanner(composeView, "Password needs at least 6 characters.", "error");
    btn.disabled = false;
    btn.textContent = old;
    return;
  }
  try {
    const sealed = usePassword ? await sealWithPassword(text, password) : await sealNote(text);
    const res = await fetch("/api/notes", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        ciphertext: sealed.ciphertext,
        iv: sealed.iv,
        burnAfterRead: $("burnToggle").checked,
        ttlHours: Number($("ttlSelect").value),
        ...(sealed.wrappedKey ? { wrappedKey: sealed.wrappedKey, kdfSalt: sealed.kdfSalt } : {}),
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || "Could not seal that note.");
    const link = `${location.origin}/n/${data.id}#k=${usePassword ? "pwd" : sealed.keyFragment}`;
    $("shareLink").value = link;
    $("shareBox").hidden = false;
    const when = new Date(data.expiresAt);
    $("shareNote").textContent = usePassword
      ? `Password-protected note sealed until ${when.toLocaleString()}. Send the link AND the password by separate channels — the recipient types the password into this page to unlock it. Wrong guesses don't destroy the note; expiry does.`
      : $("burnToggle").checked
        ? `Burn-after-reading note sealed. It destroys itself after the first successful read, and expires for good on ${when.toLocaleString()}. Send the link — whoever opens it needs the full link, key included.`
        : `Sealed until ${when.toLocaleString()}. Anyone with this exact link can read it until then; without the key in the fragment, the server copy is unreadable noise.`;
    showBanner(composeView, "", null);
    $("shareLink").select();
  } catch (err) {
    showBanner(composeView, err.message === "Failed to fetch" ? "Couldn't reach the sealing service. Try again in a moment." : err.message, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = old;
  }
});

$("copyLinkBtn").addEventListener("click", async () => {
  const link = $("shareLink").value;
  try { await navigator.clipboard.writeText(link); $("shareNote").textContent = "Copied — paste it anywhere private."; }
  catch {
    $("shareLink").select();
    try { document.execCommand("copy"); $("shareNote").textContent = "Copied — paste it anywhere private."; }
    catch { $("shareNote").textContent = "Select the link and copy it manually."; }
  }
});
$("newNoteBtn").addEventListener("click", () => {
  $("noteText").value = "";
  $("shareBox").hidden = true;
  $("noteText").focus();
});

/* ---------- Read ---------- */
async function maybeRead() {
  const m = /^\/n\/([A-Za-z0-9_-]+)\/?$/.exec(location.pathname);
  if (!m) return;
  composeView.hidden = true;
  readView.hidden = false;
  const keyFragment = (location.hash.match(/k=([^&]+)/) || [])[1];
  if (!keyFragment) {
    // Do NOT fetch: for burn-after-reading notes a fetch would destroy the
    // note before anyone can decrypt it.
    showBanner(readView, "This link is missing its key (the part after #). Without it, nobody — including us — can decrypt the note. Ask the sender for the complete link.", "error");
    return;
  }
  const fetchAndRender = async () => {
    showBanner(readView, "Fetching sealed note…", null);
    try {
    const res = await fetch("/api/notes/" + encodeURIComponent(m[1]));
    const data = await res.json().catch(() => ({}));
    if (res.status === 404) {
      showBanner(readView, data.error || "That note doesn't exist — it may already have been read (burn-after-reading) or expired.", "error");
      return;
    }
    if (!res.ok) throw new Error(data.error || "Could not fetch that note.");

    const renderText = (text) => {
      $("readText").textContent = text;
      $("readPaper").hidden = false;
      const bits = [];
      if (data.burnAfterRead) bits.push("Burn-after-reading: that was the only read. This note has now been wiped from the server.");
      bits.push("Expires " + new Date(data.expiresAt).toLocaleString() + ".");
      showBanner(readView, bits.join(" "), data.burnAfterRead ? "warn" : null);
      // Scrub any key material from the address bar/history once read.
      history.replaceState(null, "", location.pathname);
    };

    if (data.wrappedKey) {
      // Password-protected: prompt, then unwrap locally. Wrong passwords
      // don't destroy the note (by design — expiry does).
      showBanner(readView, "This note is password-protected. Enter the password the sender gave you.", null);
      const prompt = $("pwdPrompt");
      prompt.hidden = false;
      prompt.addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          const text = await openWithPassword({
            ciphertext: data.ciphertext, iv: data.iv,
            wrappedKey: data.wrappedKey, kdfSalt: data.kdfSalt,
            password: $("readPassword").value,
          });
          prompt.hidden = true;
          renderText(text);
        } catch {
          showBanner(readView, "That password didn't unlock this note. Try again — the note is still sealed until it expires.", "error");
        }
      });
      return;
    }

    const text = await openNote({ ciphertext: data.ciphertext, iv: data.iv, keyFragment });
    renderText(text);
    } catch (e) {
      showBanner(readView, "Couldn't decrypt that note — the link may be damaged or incomplete.", "error");
    }
  };
  try {
    const metaRes = await fetch("/api/notes/" + encodeURIComponent(m[1]) + "/meta");
    const meta = await metaRes.json().catch(() => ({}));
    if (metaRes.status === 404) {
      showBanner(readView, meta.error || "That note doesn't exist — it may already have been read (burn-after-reading) or expired.", "error");
      return;
    }
    if (!metaRes.ok) throw new Error(meta.error || "Could not check that note.");
    if (meta.burnAfterRead) {
      showBanner(readView, "This is a burn-after-reading note: opening it will permanently wipe it from the server after this read. Make sure you have the complete link (including the key after #) before continuing.", "warn");
      const btn = document.createElement("button");
      btn.className = "btn";
      btn.type = "button";
      btn.textContent = "Open note — burn after reading";
      btn.addEventListener("click", () => { btn.remove(); fetchAndRender(); });
      readView.append(btn);
      return;
    }
    fetchAndRender();
  } catch (e) {
    showBanner(readView, "Couldn't check that note — the link may be damaged or incomplete.", "error");
  }
}
maybeRead();
