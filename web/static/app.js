// ephemshare page logic. Loaded as a module from 'self' only (strict CSP,
// Trusted Types enforced): no inline scripts, no innerHTML.
import { seal, keysFor, open, fragment, parseFragment } from "./crypto.js";

const $ = (id) => document.getElementById(id);
const te = new TextEncoder();

function show(el, on = true) {
  el.hidden = !on;
}

function fail(el, msg) {
  el.textContent = msg;
  show(el);
}

function fmtBytes(n) {
  return n < 1024 ? `${n} B` : `${(n / 1024).toFixed(1)} KiB`;
}

function fmtDate(iso) {
  return iso ? new Date(iso).toLocaleString() : "—";
}

async function api(path, body) {
  const headers = { "Content-Type": "application/json" };
  const csrf = document.querySelector('meta[name="csrf-token"]');
  if (csrf) headers["X-CSRF-Token"] = csrf.content;
  const res = await fetch(path, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
  });
  let data = {};
  try {
    data = await res.json();
  } catch {
    /* non-JSON error */
  }
  return { status: res.status, data };
}

function initCopy() {
  document.addEventListener("click", async (ev) => {
    const btn = ev.target.closest("button[data-copy]");
    if (!btn) return;
    const target = $(btn.dataset.copy);
    try {
      await navigator.clipboard.writeText(target.value);
    } catch {
      target.select();
      document.execCommand("copy");
    }
    const label = btn.textContent;
    btn.textContent = "Copied";
    setTimeout(() => (btn.textContent = label), 1500);
  });
}

function initConfirm() {
  document.addEventListener("submit", (ev) => {
    const msg = ev.target.dataset && ev.target.dataset.confirm;
    if (msg && !window.confirm(msg)) ev.preventDefault();
  });
}

function initCreate() {
  const form = $("create-form");
  if (!form) return;
  const maxBytes = Number(form.dataset.maxBytes);
  const secret = $("secret");
  const size = $("size");
  const err = $("create-error");
  const btn = $("create-btn");

  secret.addEventListener("input", () => {
    const n = te.encode(secret.value).length;
    size.textContent = fmtBytes(n);
    size.classList.toggle("over", n > maxBytes);
  });

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    show(err, false);
    const text = secret.value;
    const passphrase = $("passphrase").value;
    if (!text.trim()) return fail(err, "Enter a secret first.");
    if (te.encode(text).length > maxBytes) return fail(err, `The secret is larger than ${fmtBytes(maxBytes)}.`);
    btn.disabled = true;
    btn.textContent = passphrase ? "Encrypting (this takes a moment)…" : "Encrypting…";
    try {
      const sealed = await seal(text, passphrase);
      const { status, data } = await api("/api/v1/secrets", {
        ciphertext: sealed.ciphertext,
        auth: sealed.auth,
        ttl: Number($("ttl").value),
        passphrase: passphrase !== "",
      });
      if (status !== 201) return fail(err, data.error || `The server returned an error (${status}).`);
      const link = `${location.origin}/s/${data.id}#${fragment(sealed.key, passphrase !== "")}`;
      const receipt = `${location.origin}/r#${data.receipt}`;
      secret.value = "";
      $("passphrase").value = "";
      $("result-link").value = link;
      $("result-receipt").value = receipt;
      $("result-receipt-open").href = receipt;
      $("result-expiry").textContent = `on ${fmtDate(data.expires_at)}`;
      show($("result-pass"), passphrase !== "");
      show($("create-section"), false);
      show($("result-section"));
      $("result-link").select();
    } catch (e) {
      fail(err, "Encryption failed. Your browser may not support WebCrypto, or the page is not served over HTTPS.");
    } finally {
      btn.disabled = false;
      btn.textContent = "Create secret link";
    }
  });
}

function initReveal() {
  const form = $("reveal-form");
  if (!form) return;
  const err = $("reveal-error");
  const btn = $("reveal-btn");
  const parsed = parseFragment(location.hash);
  if (!parsed) {
    show(form, false);
    return fail(err, "This link is incomplete: the part after # is missing or damaged. Ask the sender to copy the whole link.");
  }
  show($("pass-field"), parsed.passphrase);
  if (parsed.passphrase) $("reveal-pass").required = true;

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    show(err, false);
    btn.disabled = true;
    btn.textContent = parsed.passphrase ? "Checking passphrase…" : "Revealing…";
    try {
      const keys = await keysFor(parsed.key, parsed.passphrase ? $("reveal-pass").value : "");
      const { status, data } = await api("/api/v1/reveal", { id: form.dataset.id, auth: keys.auth });
      if (status === 403) {
        const left = data.remaining;
        if (left === 0) {
          show(form, false);
          return fail(err, data.error);
        }
        return fail(err, `Wrong passphrase. ${left} attempt${left === 1 ? "" : "s"} left before the secret is destroyed.`);
      }
      if (status !== 200) {
        show(form, false);
        return fail(err, data.error || `The server returned an error (${status}).`);
      }
      $("secret-out").value = await open(data.ciphertext, keys);
      // Drop the key from the address bar and history.
      history.replaceState(null, "", location.pathname);
      show($("reveal-section"), false);
      show($("secret-section"));
    } catch (e) {
      fail(err, "Could not decrypt the secret. The link may be damaged.");
    } finally {
      btn.disabled = false;
      btn.textContent = "Reveal secret";
    }
  });
}

function initReceipt() {
  if (document.body.dataset.page !== "receipt") return;
  const err = $("receipt-error");
  // The receipt token gives access to the secret's metadata and to burning
  // it, so take it out of the address bar and history (like the reveal page
  // does with the key). It is kept for this tab so a reload still works, and
  // the full link is shown for copying.
  const KEY = "ephemshare-receipt";
  let token = location.hash.slice(1);
  if (token) {
    try {
      sessionStorage.setItem(KEY, token);
    } catch {
      /* storage blocked: a reload will need the link again */
    }
    history.replaceState(null, "", location.pathname);
  } else {
    try {
      token = sessionStorage.getItem(KEY) || "";
    } catch {
      token = "";
    }
  }
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) {
    return fail(err, "This receipt link is incomplete: the part after # is missing or damaged.");
  }
  const burn = $("burn-btn");

  async function load() {
    const { status, data } = await api("/api/v1/receipt", { receipt: token });
    if (status !== 200) {
      show($("receipt"), false);
      show(burn, false);
      return fail(err, status === 404 ? "No such receipt. It may have been purged after the secret expired." : data.error || `Error ${status}`);
    }
    const st = $("r-status");
    st.textContent = data.status;
    st.className = `badge ${data.status}`;
    $("r-created").textContent = fmtDate(data.created_at);
    $("r-expires").textContent = fmtDate(data.expires_at);
    $("r-viewed").textContent = fmtDate(data.viewed_at);
    $("r-burned").textContent = fmtDate(data.burned_at);
    $("r-pass").textContent = data.passphrase ? "yes" : "no";
    $("r-failed").textContent = String(data.failed_attempts);
    $("receipt-link").value = `${location.origin}${location.pathname}#${token}`;
    show($("receipt"));
    show($("receipt-link-field"));
    show(burn, data.status === "pending");
  }

  burn.addEventListener("click", async () => {
    if (!window.confirm("Burn this secret? The link will stop working for the recipient.")) return;
    burn.disabled = true;
    const { status, data } = await api("/api/v1/receipt/burn", { receipt: token });
    burn.disabled = false;
    if (status !== 200) fail(err, data.error || `Error ${status}`);
    await load();
  });

  load().catch(() => fail(err, "Could not load the receipt."));
}

initCopy();
initConfirm();
initCreate();
initReveal();
initReceipt();
