// ephemshare client-side encryption, scheme v1. Must stay byte-for-byte
// compatible with internal/e2e/e2e.go (see that file for the description).

const te = new TextEncoder();
const td = new TextDecoder("utf-8", { fatal: true });
const subtle = globalThis.crypto.subtle;

export const KEY_SIZE = 32;
export const PBKDF2_ITERATIONS = 600000;
const PBKDF2_SALT = "ephemshare/v1/pbkdf2";
const INFO_ENC = "ephemshare/v1/enc";
const INFO_AUTH = "ephemshare/v1/auth";
const AAD = te.encode("ephemshare/v1");
const PASS_SUFFIX = ".p";

function concat(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function toBinary(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  }
  return s;
}

function fromBinary(s) {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

export function b64(bytes) {
  return btoa(toBinary(bytes));
}

export function fromB64(s) {
  return fromBinary(atob(s));
}

export function b64url(bytes) {
  return b64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromB64url(s) {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("invalid base64url");
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  return fromB64(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
}

// Passphrases are NFC-normalised on both sides so that the same visible
// text always derives the same key.
function normalise(passphrase) {
  return passphrase ? passphrase.normalize("NFC") : "";
}

async function derive(key, passphrase) {
  let ikm = key;
  passphrase = normalise(passphrase);
  if (passphrase) {
    const pw = await subtle.importKey("raw", te.encode(passphrase), "PBKDF2", false, ["deriveBits"]);
    const salt = concat(te.encode(PBKDF2_SALT), key);
    const pk = new Uint8Array(
      await subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS }, pw, 256),
    );
    ikm = concat(key, pk);
  }
  const base = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits", "deriveKey"]);
  const hkdf = (info) => ({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: te.encode(info) });
  const encKey = await subtle.deriveKey(hkdf(INFO_ENC), base, { name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
  const auth = new Uint8Array(await subtle.deriveBits(hkdf(INFO_AUTH), base, 256));
  return { encKey, auth: b64url(auth) };
}

// seal encrypts text. It returns the key (kept in the link fragment), the
// auth token and the base64 ciphertext (both sent to the server).
export async function seal(text, passphrase) {
  const key = globalThis.crypto.getRandomValues(new Uint8Array(KEY_SIZE));
  const { encKey, auth } = await derive(key, passphrase);
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv, additionalData: AAD }, encKey, te.encode(text)));
  return { key, auth, ciphertext: b64(concat(iv, ct)) };
}

// keysFor derives the decryption key and the auth token the server needs
// to release the ciphertext.
export async function keysFor(key, passphrase) {
  return derive(key, passphrase);
}

// open decrypts a base64 ciphertext with keys from keysFor.
export async function open(ciphertext, keys) {
  const raw = fromB64(ciphertext);
  if (raw.length < 12 + 16) throw new Error("ciphertext too short");
  const pt = await subtle.decrypt(
    { name: "AES-GCM", iv: raw.subarray(0, 12), additionalData: AAD },
    keys.encKey,
    raw.subarray(12),
  );
  return td.decode(pt);
}

export function fragment(key, passphrase) {
  return b64url(key) + (passphrase ? PASS_SUFFIX : "");
}

// parseFragment reads "#<key>[.p]". It returns null if it is malformed.
export function parseFragment(hash) {
  let f = hash.startsWith("#") ? hash.slice(1) : hash;
  const passphrase = f.endsWith(PASS_SUFFIX);
  if (passphrase) f = f.slice(0, -PASS_SUFFIX.length);
  try {
    const key = fromB64url(f);
    if (key.length !== KEY_SIZE) return null;
    return { key, passphrase };
  } catch {
    return null;
  }
}
