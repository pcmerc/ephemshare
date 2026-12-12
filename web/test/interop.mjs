// Interop helper for internal/e2e tests: runs web/static/crypto.js under
// Node's WebCrypto.
//   node interop.mjs seal <passphrase> <plaintext>   -> JSON {fragment, auth, ciphertext}
//   node interop.mjs open <fragment> <passphrase> <ciphertext> -> JSON {auth, plaintext}
import { seal, keysFor, open, fragment, parseFragment } from "../static/crypto.js";

const [mode, ...args] = process.argv.slice(2);
if (mode === "seal") {
  const [passphrase, text] = args;
  const s = await seal(text, passphrase);
  console.log(JSON.stringify({ fragment: fragment(s.key, passphrase !== ""), auth: s.auth, ciphertext: s.ciphertext }));
} else if (mode === "open") {
  const [frag, passphrase, ct] = args;
  const p = parseFragment(frag);
  const keys = await keysFor(p.key, passphrase);
  console.log(JSON.stringify({ auth: keys.auth, plaintext: await open(ct, keys) }));
} else {
  process.exit(2);
}
