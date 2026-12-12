# Security model

## Reporting

Report vulnerabilities privately with a GitHub security advisory on this repository, not in a public issue.

## What the server can and cannot see

| Data | Where it lives | Server sees it? |
|---|---|---|
| Secret plaintext | sender's and recipient's browser | never |
| Encryption key `K` | link `#fragment` only | never (browsers do not send fragments) |
| Passphrase | typed by sender and recipient | never |
| Ciphertext | database, until viewed, burned or expired | yes, but cannot decrypt it |
| Link ID | link path | only as SHA-256 in the database |
| Auth token | derived from `K` (+ passphrase) | only as SHA-256 in the database |
| Receipt token | receipt `#fragment` | only as SHA-256 in the database |
| Session / API tokens | cookie / `Authorization` header | only as SHA-256 in the database |
| Account passwords | | Argon2id hashes (64 MiB, t=3, p=2) |

A complete database dump therefore exposes no secrets and no usable links, sessions or tokens.

## Encryption (scheme v1)

```
K       = 32 random bytes (Web Crypto / crypto/rand)
ikm     = K                                          without passphrase
ikm     = K || PBKDF2-SHA256(NFC(P), "ephemshare/v1/pbkdf2" || K, 600 000, 32)
encKey  = HKDF-SHA256(ikm, info = "ephemshare/v1/enc")
auth    = HKDF-SHA256(ikm, info = "ephemshare/v1/auth")
blob    = nonce(12) || AES-256-GCM(encKey, nonce, plaintext, aad = "ephemshare/v1")
link    = https://host/s/<id>#<base64url(K)>[.p]
```

- The server releases the ciphertext only to a caller that proves knowledge of `auth`. Someone who learns just the link ID (from a proxy log, for example) cannot read the secret.
- With a passphrase, `auth` also depends on the passphrase. The server rejects wrong passphrases without consuming the secret, counts them, and destroys the secret after `EPHEMSHARE_MAX_ATTEMPTS`. Because the PBKDF2 salt contains `K`, offline guessing needs the full link. Without a passphrase, a wrong `auth` cannot be a typo, so it is answered like an unknown link and never counted.
- Go (`internal/e2e`) and the browser (`web/static/crypto.js`) share the scheme; `TestBrowserInterop` checks both directions.

## Web hardening

- CSP: `default-src 'none'`, scripts and styles from `'self'` only (no inline code), Trusted Types enforced, `frame-ancestors 'none'`, `form-action 'self'`, `base-uri 'none'`.
- Also sent: `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, COOP/COEP/CORP same-origin, `Cache-Control: no-store`, `X-Robots-Tag: noindex`, and HSTS unless insecure cookies are enabled.
- CSRF: Go's `http.CrossOriginProtection` (Fetch Metadata / Origin) on every unsafe request, plus a per-session synchronizer token on forms and session-authenticated API calls. The JSON API also requires `Content-Type: application/json`.
- Sessions: random 256-bit tokens, `__Host-` cookie, `HttpOnly`, `Secure`, `SameSite=Strict`, rotated at login and on password change (all other sessions are signed out), fixed 12 h lifetime. A password change or an admin password reset also revokes the account's API tokens.
- Logins: rate limits per IP, per account and IP (so a stranger cannot lock someone out of sign-in from one address), and a looser cap per account across all IPs; a dummy Argon2id verification for unknown or disabled users so timing does not reveal which accounts exist.
- Authorization: owners can only list and burn their own secrets; out-of-scope objects and admin routes return 404.
- Request bodies are size-limited, JSON rejects unknown fields, and identifiers are validated before touching the database.
- Logs record route patterns (`GET /s/{id}`), never raw paths, so link IDs never reach logs.
- The reveal page never touches the database. Only the recipient's explicit **Reveal** click consumes the secret, so link unfurlers and mail scanners cannot burn it.
- After a reveal, the key is removed from the address bar and history (`history.replaceState`).
- The receipt page likewise removes the receipt token from the address bar and history, keeping it only for the current tab and showing the link to copy.

## Operational advice

- Published images are signed with Sigstore cosign (keyless, tied to this repository's release workflow) and built from digest-pinned base images. Verify the signature before deploying; the command is in the README.

- Serve over HTTPS only. Set `EPHEMSHARE_TRUSTED_PROXIES` to your reverse proxy so rate limits see real client IPs, and do not expose the app port directly.
- Use TLS to the database (`sslmode=verify-full`, `tls=true`, `rediss://`) when it is on another host.
- Send the passphrase through a different channel than the link.
- Rate limits are kept in memory per instance. With several instances, also rate-limit at the proxy.

## Known limitations

- Trust in the server operator: a malicious server could serve modified JavaScript that leaks keys. This is inherent to browser-based end-to-end encryption. The CLI does not have this problem.
- A person holding only the link ID (without the fragment) can destroy a passphrase-protected secret by exhausting its attempts. They still cannot read it. Secrets without a passphrase cannot be destroyed this way.
- Receipts reveal metadata (creation, expiry and view times, size) to whoever holds the receipt link.
- Secret length is visible to the server (ciphertext size).
