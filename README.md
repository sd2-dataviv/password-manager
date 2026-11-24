# Vault: Password Manager

A password manager for storing website credentials, built with **React + FastAPI + PostgreSQL**.

It uses **zero-knowledge** encryption. Every credential is encrypted in the browser before it is sent to the server. The server and database store only ciphertext. They never see your master password or any stored username, password, URL or note.

## Features

- Accounts with a master password (minimum 12 characters, with a strength meter)
- Add, edit, delete, search and favorite logins (name, username, password, website, notes)
- Password generator: length 8–64, choice of character sets, option to skip look-alike characters. It uses `crypto.getRandomValues` with rejection sampling.
- Password health: flags **weak** and **reused** passwords, with filters for each
- One-click copy. The clipboard is cleared after 30 seconds.
- Auto-lock after 15 minutes of inactivity. Reloading the page also locks the vault, because keys exist only in memory.
- Change master password. This re-wraps the vault key and signs out other devices.
- Dark mode, keyboard shortcut (`/` to search), responsive layout

## Security design

```
master password ─PBKDF2-SHA256 (600,000 iterations, random salt)─► master key
master key ─HKDF("pm:auth:v1")─► auth key  ──► server stores Argon2id(auth key)
master key ─HKDF("pm:kek:v1")──► key-encryption key (never leaves the browser)
key-encryption key ─AES-256-GCM wrap─► random vault key ──► server stores the wrapped key
vault key ─AES-256-GCM (item id bound as associated data)─► each item ──► server stores ciphertext
```

| Threat | Mitigation |
| --- | --- |
| Database or server compromise | Only Argon2id hashes of derived keys, wrapped keys and AES-GCM ciphertext are stored. Reading anything requires brute-forcing PBKDF2 against each master password. |
| Online password guessing | Per-IP rate limits (stored in Postgres, so they hold across workers and replicas) and a per-account lockout after 5 failures |
| Account enumeration | `prelogin` returns a deterministic decoy salt for unknown emails. Login failures are identical and do the same Argon2 work whether or not the account exists. |
| Session theft | Random bearer tokens held in memory only (not `localStorage`). Only their SHA-256 is stored. Sessions expire after 15 minutes idle or 12 hours total, and are revoked on logout or password change. |
| Ciphertext tampering or swapping | AES-GCM authenticates every item, and each item's id is bound into it as associated data |
| XSS, clickjacking, sniffing | Strict CSP (no inline scripts), `X-Frame-Options: DENY`, `nosniff`, HSTS in production, no `innerHTML` with user data |
| Host-header and oversized-request abuse | `TrustedHostMiddleware` allowlist and a 1 MB request-body limit |
| Misconfiguration | The app **refuses to start** in production with a default or short secret, wildcard trusted hosts, or wildcard CORS |

**The master password cannot be recovered.** If a user forgets it, their vault cannot be decrypted by anyone.

## Project layout

```
Dockerfile                  multi-stage: builds React, runs FastAPI as a non-root user
docker-compose.yml          development database (localhost:5433)
docker-compose.prod.yml     production stack: Postgres + app + Caddy (automatic HTTPS)
deploy/Caddyfile            reverse proxy / TLS config
.github/workflows/ci.yml    lint, tests, migration check, frontend build, Docker build
backend/
  app/main.py               app assembly, health/readiness, static frontend
  app/config.py             settings + production safety checks
  app/middleware.py         request IDs, access log, security headers, body limit
  app/ratelimit.py          Postgres-backed per-IP rate limiting
  app/maintenance.py        periodic purge of expired sessions / counters
  app/routers/              auth + encrypted vault CRUD
  migrations/               Alembic migrations
  tests/                    pytest suite (schema built through the migrations)
frontend/
  src/lib/crypto.ts         all client-side cryptography (Web Crypto API)
  src/lib/session.ts        register / unlock / change-password flows
  src/components/           UI
```

## Local development

Prerequisites: Docker, Python 3.11+, Node 20.19+.

```bash
# 1. Database
docker compose up -d

# 2. Backend
cd backend
python -m venv .venv
.venv\Scripts\activate                 # macOS/Linux: source .venv/bin/activate
pip install -r requirements-dev.txt
copy .env.example .env                 # macOS/Linux: cp
alembic upgrade head                   # create / update the schema
uvicorn app.main:app --reload --port 8000

# 3. Frontend (second terminal)
cd frontend
npm install
npm run dev                            # http://127.0.0.1:5173, proxies /api to :8000
```

API docs are at http://127.0.0.1:8000/api/docs. They are disabled in production unless `PM_ENABLE_DOCS=true`.

### Checks

```bash
cd backend
ruff check . && ruff format --check .
pytest                     # API, migrations-vs-models drift, rate limits, config safety (needs dev DB)

cd frontend
npm run typecheck && npm test && npm run build
```

CI (`.github/workflows/ci.yml`) runs all of this, checks that migrations apply to an empty database in both directions, and builds the Docker image.

## Production deployment

The production stack is three containers:

- **Caddy** terminates TLS and gets certificates from Let's Encrypt automatically.
- **app** runs FastAPI and serves the built React app. It runs as a non-root user with a read-only filesystem, no Linux capabilities, and multiple uvicorn workers.
- **PostgreSQL** sits on an internal network with no published ports.

```bash
# On a server with Docker, where DNS for your domain points and ports 80/443 are open:
cp .env.production.example .env.production
#   DOMAIN=vault.example.com
#   POSTGRES_PASSWORD=<python -c "import secrets; print(secrets.token_hex(32))">
#   PM_SECRET_KEY=<another one>

docker compose -f docker-compose.prod.yml --env-file .env.production up -d --build
docker compose -f docker-compose.prod.yml --env-file .env.production logs -f app
```

The app container runs `alembic upgrade head` on startup. Migrations take a Postgres advisory lock, so several replicas can start at once safely. To run migrations as a separate release step instead, set `RUN_MIGRATIONS=false` on the app and run:

```bash
docker compose -f docker-compose.prod.yml --env-file .env.production run --rm app alembic upgrade head
```

### Deploying behind your own proxy or platform

The image works on its own: `docker build -t password-manager .`. Provide:

| Variable | Required | Notes |
| --- | --- | --- |
| `PM_DATABASE_URL` | yes | `postgresql+psycopg://user:pass@host:5432/db` |
| `PM_SECRET_KEY` | yes | ≥ 32 random characters. Keep it stable: changing it changes decoy salts. |
| `PM_TRUSTED_HOSTS` | yes | JSON list, e.g. `["vault.example.com"]` |
| `WEB_CONCURRENCY` | no | uvicorn workers (default 2) |
| `FORWARDED_ALLOW_IPS` | no | Proxy IPs trusted for `X-Forwarded-For` (default `*`). **Restrict this if the container is reachable other than through your proxy**, or rate limits can be bypassed. |
| `RUN_MIGRATIONS` | no | `true` (default) runs migrations on start |

You must terminate TLS in front of the app. Browsers only allow Web Crypto on HTTPS, and the app sends HSTS.

### Operations

- **Health checks:** `GET /api/health` (liveness, no DB) and `GET /api/ready` (readiness, checks the DB).
- **Logs:** JSON lines on stdout, one access line per request with `request_id`, method, path, status and duration. Every response carries `X-Request-ID`, and a valid incoming one is propagated. Request bodies, headers and query strings are never logged.
- **Housekeeping:** expired sessions and old rate-limit counters are purged every 10 minutes.
- **Backups:** the database holds only ciphertext, but it is still the only copy of users' vaults. Back it up regularly and test restores:

  ```bash
  # backup
  docker compose -f docker-compose.prod.yml --env-file .env.production exec -T db \
    pg_dump -U vault -Fc vault > vault-$(date +%F).dump
  # restore (into an empty database)
  docker compose -f docker-compose.prod.yml --env-file .env.production exec -T db \
    pg_restore -U vault -d vault --clean --if-exists < vault-YYYY-MM-DD.dump
  ```

- **Schema changes:** edit `app/models.py`, then run `alembic revision --autogenerate -m "describe change"`. Review the generated file and commit it. The test suite fails if models and migrations drift apart.

## Configuration reference

All settings are environment variables with the `PM_` prefix. See [backend/app/config.py](backend/app/config.py) and [backend/.env.example](backend/.env.example).

| Variable | Default | Purpose |
| --- | --- | --- |
| `PM_ENVIRONMENT` | `development` | `production` enables HSTS, JSON logs, disabled docs, strict config validation |
| `PM_SESSION_IDLE_MINUTES` / `PM_SESSION_MAX_HOURS` | `15` / `12` | Session lifetime (also drives UI auto-lock) |
| `PM_MAX_FAILED_LOGINS` / `PM_LOCKOUT_MINUTES` | `5` / `15` | Per-account lockout |
| `PM_LOGIN_ATTEMPTS_PER_MINUTE` | `10` | Per-IP limit on login and change-password |
| `PM_PRELOGIN_REQUESTS_PER_MINUTE` | `30` | Per-IP limit on prelogin |
| `PM_REGISTRATIONS_PER_HOUR` | `10` | Per-IP limit on sign-ups |
| `PM_MAX_REQUEST_BYTES` | `1000000` | Request body limit |
| `PM_DB_POOL_SIZE` / `PM_DB_MAX_OVERFLOW` | `5` / `10` | Per-worker connection pool. Keep workers × (pool + overflow) below Postgres `max_connections`. |
| `PM_LOG_LEVEL` / `PM_LOG_JSON` | `INFO` / auto | Logging |
| `PM_AUTH_MODE` | `password` | `platform` replaces the login with WorkflowHub sign-in (see below) |
| `PM_ALLOW_ANY_HOST` | `false` | Allow `PM_TRUSTED_HOSTS=["*"]` in production, for hosts whose proxy picks the hostname |

## WorkflowHub deployment

`python workflow/build_zip.py` writes `dist/password-manager-workflow.zip`, an application upload for WorkflowHub. It uses [workflow/node.yaml](workflow/node.yaml) and [workflow/docker-compose.yml](workflow/docker-compose.yml), and keeps its generated secrets in `workflow/.env` (gitignored; keep it, the same secrets must be reused on every upload).

That deployment runs with `PM_AUTH_MODE=platform`: there is no login form, no master password and no lock screen. WorkflowHub's gate signs users in and the backend checks their platform token with the auth service at `WFH_AUTH_SERVICE_URL`. **This mode is not zero-knowledge:** each user's vault key is derived on the server from `PM_SECRET_KEY`, so the server (and anyone who obtains the database plus that key) can decrypt vaults. Changing `PM_SECRET_KEY` makes every saved item unreadable.

## Roadmap

- Encrypted export/import and account deletion
- Two-factor authentication (TOTP or WebAuthn) as an extra login step
- Browser extension for autofill
- Metrics endpoint (Prometheus) and error tracking (e.g. Sentry)
