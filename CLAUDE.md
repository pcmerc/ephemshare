# CLAUDE.md

Guidance for Claude Code when working in this repository.

## Commits and authorship

- Author and commit as the maintainer, not as Claude:
  ```bash
  git config user.name pcmerc
  git config user.email 7016277+pcmerc@users.noreply.github.com
  ```
- Do not add `Co-Authored-By: Claude` or `Claude-Session:` trailers to commit messages.

## Project

ephemshare is a one-time, end-to-end encrypted secret sharing server, web UI and CLI written in Go. The module path is `github.com/pcmerc/ephemshare`.

- `cmd/ephemshare`: single binary (`serve`, `user`, `send`, `get`, `receipt`, `healthcheck`).
- `internal/`: `auth` (Argon2id), `client` (CLI API client), `config` (`EPHEMSHARE_*` env), `e2e` (encryption scheme), `secure` (tokens, hashes), `server` (HTTP, API, pages), `store` (memory, SQLite, Redis, MySQL, PostgreSQL).
- `web/`: embedded templates and static assets; `web/static/crypto.js` mirrors `internal/e2e`.

## Commands

- `make build`, `make dev`, `make test`, `make test-db`, `make lint`, `make vuln`, `make docker`.

## Conventions

- Security is the top priority. The server must never see plaintext or keys. Keep the CSP free of inline scripts and styles, and never use `innerHTML` (Trusted Types are enforced).
- Any change to the encryption scheme must change `internal/e2e` and `web/static/crypto.js` together and keep `TestBrowserInterop` passing.
- Every `Store` method must behave the same on all five backends; add cases to `internal/store/store_test.go` rather than backend-specific tests.
- Check ownership on every object access and return 404 when out of scope.
- Store tokens only as SHA-256 hashes; never log raw paths, tokens or DSNs.
