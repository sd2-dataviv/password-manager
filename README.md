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
- **Ubuntu machine management** (in progress): enroll Ubuntu 22.04/24.04 machines; create, lock, unlock and delete their local users; set, rotate and store their passwords; manage their `sudo` rights, groups, SSH keys and expiry; adopt users that already exist; review changes made on a machine by hand; and add a user to many machines at once. See [Managing Ubuntu machines](#managing-ubuntu-machines).
- **Windows machine management**: enroll Windows 10/11 machines, see their local accounts, groups and password policy, create, change, disable and delete accounts, set their passwords (sealed to the machine), manage local groups, adopt existing accounts, review changes made by hand (drift), and add one account to several machines. See [Windows machines](#windows-machines).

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
agent/                      pm-agent, installed on each managed Ubuntu or Windows machine
  pm_agent/                 enroll / run / status (Python stdlib + python3-cryptography)
  pm_agent/windows/         Windows accounts (ctypes), folder permissions and DPAPI
  packaging/                launcher, hardened systemd unit, default agent.conf, .deb build
  packaging/windows/        MSI build (bundled Python, WinSW service), default agent.conf
  install.sh                installs from a checkout without the .deb
  tests/  e2e/              unit tests (run in Ubuntu containers), real server + agent end-to-end
  tests_windows/            Windows agent tests (run on Windows)
docs/linux-user-management.md   requirements, design, threat model and milestones
docs/windows-user-management.md the same for Windows machines
docs/agent-operations.md        operator guide: install, configure, drift, upgrade, remove
frontend/
  src/lib/crypto.ts         all client-side cryptography (Web Crypto API)
  src/lib/fleet.ts          admin signing key, machine fingerprints and trust signatures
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

## Managing Ubuntu machines

Available to every account in email + master password mode, and to admins in WorkflowHub mode (see [WorkflowHub deployment](#workflowhub-deployment)). The design is in [docs/linux-user-management.md](docs/linux-user-management.md).

A small agent runs on each machine. It connects **out** to the app over HTTPS, so no ports are opened on the machine. Changes are signed in your browser with a key kept in your encrypted vault, and the agent only accepts changes signed with that key, so even a compromised server cannot change your machines.

**What works now (milestones 1–4):** enroll machines and confirm their keys; see their local users and groups; create users with a full name, shell and optional home directory; set passwords (generated and saved in your vault as `user@machine`, or typed, at least 12 characters), optionally forcing a change at next login; rotate passwords; give users `sudo` and the groups the machine allows, or groups the app creates; manage their SSH keys (keys added on the machine by hand are kept); set an account expiry date and a maximum password age; lock users (blocks passwords and SSH keys) and unlock them; delete users (keeping their home directory unless you choose otherwise); and review everything in the audit log. Existing users are left alone until you **adopt** them. If someone changes a managed user on the machine by hand, the app shows *Changed on machine*. Nothing is overwritten until you choose to re-apply the app's settings or keep the machine's. **Add user to machines** creates the same user on several machines, each with its own password.

Passwords are hashed (SHA-512-crypt) in your browser and the hash is encrypted so that only the target machine can read it.

1. In the app, open **Machines**, choose **Create signing key** (needed once), then **Add machine**.
2. Build the agent package (`sh agent/packaging/build-deb.sh`, or download `pm-agent-deb` from CI), copy it to the Ubuntu machine and run `sudo apt install ./pm-agent_*_all.deb`.
3. Run the `sudo pm-agent enroll …` command the app shows. It works once and expires after an hour.
4. Type the **agent key fingerprint** the command printed into the app. This works like accepting an SSH host key.
5. Start the agent: `sudo systemctl enable --now pm-agent`. Its logs are in `journalctl -u pm-agent`.

Local settings, such as which groups and shells the app may use and which users it must never touch, are in `/etc/pm-agent/agent.conf` on each machine (`[safety]`: `allowed_groups`, `allowed_shells`, `never_touch`). The app offers only what a machine allows, and the agent refuses anything else even if the server asks for it.

**Upgrading the agent:** install the new package with `sudo apt install ./pm-agent_<version>_all.deb`; it restarts the agent and keeps `agent.conf`. (Machines set up with `install.sh`: copy the new `agent/` folder, run `sudo ./install.sh`, then `sudo systemctl daemon-reload && sudo systemctl restart pm-agent`.) Agent 0.3 is needed for `sudo`, groups, keys and expiry, and 0.4 for adoption and drift; the machine page says when a machine's agent is too old. To test against a development server over plain `http://`, set `allow_insecure_http = true` there.

Installing, configuring, troubleshooting and removing the agent are covered in the [operator guide](docs/agent-operations.md).

Agent checks:

```bash
docker build -f agent/tests/Dockerfile --build-arg UBUNTU=24.04 -t pm-agent-test agent && docker run --rm pm-agent-test
cd backend && PM_E2E=1 PM_E2E_UBUNTU=24.04 python -m pytest ../agent/e2e   # real server + agent from the .deb (own vault_e2e DB)
```

## Windows machines

Windows 10 and 11 machines that aren't joined to a domain can be enrolled the same way. The app shows their local accounts (administrators, groups, disabled or locked out, password age, last sign-in, Microsoft accounts), their groups and their password policy, and manages the accounts it creates or adopts: full name, description, administrator, groups, expiry, passwords (generated in the browser, saved in the vault, readable only by that machine), disabling and deleting. Changes made on the machine by hand are shown for review, as on Ubuntu. The design is in [docs/windows-user-management.md](docs/windows-user-management.md).

1. Build the installer (`agent\packaging\windows\build.ps1`, needs Python 3.12 and the WiX v5 tool), or download `pm-agent-msi` from CI, and run it on the machine. It isn't signed yet, so SmartScreen may warn.
2. In the app, **Add machine → Windows**, and run the `pm-agent enroll …` command in a new administrator PowerShell.
3. Type the agent key fingerprint into the app, then `Start-Service pm-agent`.

Settings are in `C:\ProgramData\pm-agent\agent.conf` (default `allowed_groups = Remote Desktop Users`). See the Windows section of the [operator guide](docs/agent-operations.md#windows-machines).

Windows agent tests (on Windows; in an administrator shell, two more create and delete a throwaway account):

```powershell
cd agent; python -m pytest tests_windows
```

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
| `PM_ADMIN_EMAILS` | empty | Platform mode: comma-separated WorkflowHub emails of the admins |
| `PM_PLATFORM_GATE` | `true` | Platform mode: ask WorkflowHub to put its sign-in gate in front of the app. The WorkflowHub upload sets `false` so agents can connect. |
| `PM_ALLOW_ANY_HOST` | `false` | Allow `PM_TRUSTED_HOSTS=["*"]` in production, for hosts whose proxy picks the hostname |
| `PM_ENROLLMENT_TOKEN_MINUTES` | `60` | How long an *Add machine* command stays valid |
| `PM_AGENT_OFFLINE_AFTER_SECONDS` | `120` | A machine with no check-in for this long shows as offline |
| `PM_AGENT_REQUESTS_PER_MINUTE` / `PM_ENROLLMENTS_PER_HOUR` | `30` / `30` | Per-machine and per-IP limits for the agent API |

## WorkflowHub deployment

`python workflow/build_zip.py` writes `dist/password-manager-workflow.zip`, an application upload for WorkflowHub. It uses [workflow/node.yaml](workflow/node.yaml) and [workflow/docker-compose.yml](workflow/docker-compose.yml), and keeps its generated secrets in `workflow/.env` (gitignored; keep it, the same secrets must be reused on every upload).

That deployment runs with `PM_AUTH_MODE=platform`: people sign in with their WorkflowHub account, and there is no master password and no lock screen. The backend checks every platform token, and every WorkflowHub email and password, with the auth service at `WFH_AUTH_SERVICE_URL`. **This mode is not zero-knowledge:** each user's vault key is derived on the server from `PM_SECRET_KEY`, so the server (and anyone who obtains the database plus that key) can decrypt vaults. Changing `PM_SECRET_KEY` makes every saved item unreadable.

**Roles.** Admins are the people whose WorkflowHub emails are in `PM_ADMIN_EMAILS`. Everyone else is a user.

| | User | Admin |
| --- | --- | --- |
| Own vault | Read and change it, except passwords marked *From admin*, which are read-only | Read and change |
| Other people's vaults | None | **Users** page: read, change, delete, and give read-only passwords. Opening a vault and every change are recorded in Activity. |
| Machines and Activity | None | Shared by all admins. Activity names the admin who did each thing. |

To set the admins, add a line to `workflow/.env`, then rebuild and upload the zip. The change applies on each person's next request.

```
PM_ADMIN_EMAILS=alice@example.com,bob@example.com
```

**Machines on WorkflowHub.** The first admin to open **Machines** chooses a **signing passphrase**. It encrypts the admins' signing key in the browser and is never sent to the server, so the database and `PM_SECRET_KEY` alone can't change your machines. Share it with the other admins who manage machines; each enters it once per page load. If it is lost, the key can't be recovered, and the app has no way to replace it: keep it in a safe place. A compromised server could still serve the browser code that captures the passphrase, so treat the deployment as trusted.

**No WorkflowHub gate.** WorkflowHub's sign-in gate redirects every request without a browser session to its login page, including the agents' calls to `/api/agent/*`, which carry their own tokens. So the upload sets `PM_PLATFORM_GATE=false`, and `/api/auth/platform-config` asks WorkflowHub not to put its gate in front of the app. Without the gate:

- **Open** in WorkflowHub still signs people in, with the `#sso_token` it adds to the address.
- Opening the address directly shows a form for the person's **WorkflowHub** email and password. The app passes them to WorkflowHub's auth service and doesn't keep them. It uses the same per-IP limit as other sign-ins (`PM_LOGIN_ATTEMPTS_PER_MINUTE`).
- A reload continues the session. The tab keeps the app's own session token in `sessionStorage`, never the WorkflowHub token. The session ends when the tab closes, on **Sign out**, after 15 minutes without activity, or after 12 hours (`PM_SESSION_IDLE_MINUTES`, `PM_SESSION_MAX_HOURS`). The person then signs in again.
- Every API call is still checked by the app itself, so the gate was never what kept vaults apart.

If WorkflowHub's operators have listed the app in `SSO_EDGE_ENABLED_FEATURE_IDS` (for example a glob like `password-*`), the gate stays on; ask them to take it out. After uploading, check from any machine:

```bash
curl -i https://<your-app-url>/api/agent/state
```

A `401` with a JSON body from the app means agents can connect. A `302` to `/__wfh_sso/login` means the gate is still in front of the app.

## Roadmap

- Encrypted export/import and account deletion
- Two-factor authentication (TOTP or WebAuthn) as an extra login step
- Browser extension for autofill
- Metrics endpoint (Prometheus) and error tracking (e.g. Sentry)
