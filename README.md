# ephemshare

One-time, end-to-end encrypted secret sharing, written in Go. Paste a password, API key or message, get a link, send it. The recipient opens it once, and then it is gone.

- **End-to-end encrypted.** Text is encrypted in the browser (or CLI) with AES-256-GCM. The key lives only in the link's `#fragment`, which browsers never send to the server. The server stores ciphertext it cannot read.
- **View once.** Revealing a secret deletes it atomically, on every backend. Link previewers and scanners cannot burn it: the page only fetches the secret when the recipient clicks **Reveal**.
- **Optional passphrase.** A wrong passphrase is rejected *before* the secret is consumed. After 5 wrong attempts (configurable) the secret is destroyed.
- **Expiry** from 5 minutes up to 7 days anonymously, 30 days for signed-in users (configurable).
- **Receipts.** The sender gets a private receipt link to see whether the secret was viewed, or to burn it early.
- **Optional accounts.** Administrators create users. Signed-in users get a dashboard of their secrets (metadata only), longer lifetimes and API tokens. Anonymous creation can be turned off.
- **JSON API and CLI** (`ephemshare send` / `get` / `receipt`), with the same client-side encryption.
- **Five storage backends:** in-memory, SQLite (default), Redis/Valkey, MySQL/MariaDB and PostgreSQL.
- **One static binary** with embedded assets; a distroless, non-root Docker image.

## Quick start

```bash
docker run -d --name ephemshare -p 8080:8080 -v ephemshare:/data \
  -e EPHEMSHARE_BOOTSTRAP_ADMIN=admin ghcr.io/pcmerc/ephemshare:latest
docker logs ephemshare   # shows the admin's one-time temporary password
```

Put it behind HTTPS: WebCrypto only works in secure contexts (HTTPS, or `localhost`). [`deploy/docker-compose.yml`](deploy/docker-compose.yml) runs it with PostgreSQL behind Caddy, which obtains certificates automatically.

From source (Go 1.27.5+):

```bash
make build                # bin/ephemshare
make dev                  # http://127.0.0.1:8080, in-memory store, prints an admin password
```

## Command-line client

```bash
export EPHEMSHARE_URL=https://secrets.example.com
export EPHEMSHARE_TOKEN=ephemshare_...      # optional: from Account → API tokens

ephemshare send < id_ed25519                 # prints the link; receipt goes to stderr
ephemshare send -p -ttl 1h notes.txt         # prompts for a passphrase
ephemshare get 'https://secrets.example.com/s/…#…' > secret.txt
ephemshare receipt 'https://secrets.example.com/r#…'
ephemshare receipt -burn 'https://secrets.example.com/r#…'
```

Passphrases are read from the terminal (or `-passphrase-file`), never from arguments. The CLI refuses plain HTTP except to localhost, never follows redirects, and only sends your API token to `EPHEMSHARE_URL`.

## Managing users

Accounts are created by administrators, in the web UI (**Users**) or on the server:

```bash
ephemshare user add alice            # prints a temporary password
ephemshare user add -admin bob
ephemshare user reset alice          # new temporary password, signs alice out
ephemshare user disable alice
ephemshare user list
```

New and reset users must change their password at first sign-in. With the `memory` backend, use `EPHEMSHARE_BOOTSTRAP_ADMIN` and the web UI instead.

## Configuration

All settings are environment variables; see [`.env.example`](.env.example) for the full list.

| Variable | Default | |
|---|---|---|
| `EPHEMSHARE_LISTEN` | `:8080` | Listen address |
| `EPHEMSHARE_DB_DRIVER` | `sqlite` | `memory`, `sqlite`, `redis`, `mysql`, `postgres` |
| `EPHEMSHARE_DB_DSN` | `ephemshare.db` | File path, `redis://…`, MySQL DSN or `postgres://…` URL |
| `EPHEMSHARE_TLS_CERT` / `_KEY` | | Serve HTTPS directly |
| `EPHEMSHARE_BOOTSTRAP_ADMIN` | | Create this admin if there are no users |
| `EPHEMSHARE_ALLOW_ANONYMOUS` | `true` | Let visitors without an account create secrets |
| `EPHEMSHARE_MAX_SECRET_BYTES` | `65536` | Largest secret |
| `EPHEMSHARE_DEFAULT_TTL` | `24h` | Default lifetime (`d` suffix allowed, e.g. `7d`) |
| `EPHEMSHARE_MAX_TTL_ANONYMOUS` / `_USER` | `7d` / `30d` | Longest lifetime |
| `EPHEMSHARE_MAX_ATTEMPTS` | `5` | Wrong passphrases before a secret is destroyed |
| `EPHEMSHARE_RECEIPT_RETENTION` | `7d` | How long receipt metadata outlives the secret |
| `EPHEMSHARE_RATE_LIMIT` | `30` | Create/burn requests per minute per IP |
| `EPHEMSHARE_TRUSTED_PROXIES` | | CIDRs whose `X-Forwarded-For` is trusted |
| `EPHEMSHARE_INSECURE_COOKIES` | `false` | Plain-HTTP development only |

### Backends

| Driver | Notes |
|---|---|
| `memory` | Single instance; everything is lost on restart. |
| `sqlite` | Default. Pure Go (no cgo), WAL mode, `secure_delete` on. Single instance. |
| `redis` | Native key expiry; Lua scripts make reveal and burn atomic. Not Redis Cluster. |
| `mysql` | MySQL 8 / MariaDB 10.6+. Tables are created on start. |
| `postgres` | PostgreSQL 13+. Tables are created on start. |

Multiple instances can share Redis, MySQL or PostgreSQL. Rate limits are per instance.

## API

All endpoints take and return JSON. Unsafe browser requests are checked for same origin. Session-authenticated calls also need the `X-CSRF-Token` header; bearer-token calls do not.

| Method and path | Body | Auth |
|---|---|---|
| `GET /api/v1/config` | | optional |
| `POST /api/v1/secrets` | `{ciphertext, auth, ttl, passphrase}` → `{id, receipt, expires_at}` | optional (required if anonymous is off) |
| `POST /api/v1/reveal` | `{id, auth}` → `{ciphertext}`; `403 {remaining}` on a wrong passphrase | none |
| `POST /api/v1/receipt` | `{receipt}` → status | none (receipt token) |
| `POST /api/v1/receipt/burn` | `{receipt}` | none (receipt token) |
| `GET /api/v1/me/secrets` | → `{secrets: [...]}` | account |
| `POST /api/v1/me/secrets/{id}/burn` | | account |

The encryption scheme is in [`internal/e2e/e2e.go`](internal/e2e/e2e.go) (Go) and [`web/static/crypto.js`](web/static/crypto.js) (browser); a test runs one against the other.

## Security

See [SECURITY.md](SECURITY.md) for the threat model and design. Please report vulnerabilities privately through GitHub security advisories.

## Development

```bash
make test       # unit tests (memory, SQLite, miniredis), race detector
make test-db    # store tests against real PostgreSQL, MySQL and Redis:
                #   docker compose -f deploy/test-services.yml up -d
make lint       # gofmt + go vet
make vuln       # govulncheck
```

### Releases

Every push to `main` is released automatically once CI passes: the next version is tagged and the image is published to `ghcr.io/pcmerc/ephemshare` as `X.Y.Z`, `X.Y` and `latest`. The patch number goes up by default. Put `#minor` or `#major` in the commit's first line to bump those instead; with squash merges, that is the PR title. Markers anywhere else in the message are ignored. Pushing a `vX.Y.Z` tag by hand also publishes that version, after CI passes, if the commit is on `main`; `latest` moves only if it is the newest version. Each version also gets a GitHub Release with notes from the merged PRs, the image digest, and the CLI for Linux, macOS and Windows (amd64 and arm64) with signed SHA-256 checksums; the release notes show how to verify them.

### Security checks

- **CodeQL** scans Go, JavaScript and the workflows on every PR, on `main` and weekly.
- **Image scan:** CI scans the built image with Trivy and fails on HIGH or CRITICAL vulnerabilities that have a fix, so no PR or release ships one. The published image is also scanned weekly, with results in the Security tab.
- **Dependency review:** a PR fails if it adds a dependency with a known HIGH or CRITICAL vulnerability.
- **Signed images:** every published image is signed with Sigstore cosign (keyless, using the release workflow's identity). To verify one:

  ```bash
  cosign verify ghcr.io/pcmerc/ephemshare:latest \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity-regexp '^https://github.com/pcmerc/ephemshare/.github/workflows/release.yml@'
  ```
- **Pinned tools:** the Trivy and cosign images the workflows run are pinned by digest in `.github/tools/Dockerfile`.
- **Dependabot** opens weekly update PRs for Go modules, GitHub Actions, the Docker base images and those tool images, once a new version has been public for 7 days (security updates are not delayed). Updates made and signed by Dependabot are merged automatically once every check passes if they are patch or minor Go module updates, or patch updates to Docker images. GitHub Actions updates and anything larger wait for review. Those merges don't publish a release by themselves; they go out with the next release.

## License

Copyright (C) 2026 pcmerc

ephemshare is free software: you can redistribute it and/or modify it under the terms of the [GNU General Public License](LICENSE) as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version (`GPL-3.0-or-later`).

ephemshare is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.
