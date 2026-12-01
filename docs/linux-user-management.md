# Linux User Management: Requirements & Design

| | |
| --- | --- |
| **Status** | Approved 2026-11-28. Milestones 1–4 built; milestone 2 verified on a real machine, milestones 3 and 4 awaiting sign-off. |
| **Feature** | Manage local users on Ubuntu machines from the password manager |
| **Scope decided** | Agent on each machine · Ubuntu 22.04 / 24.04 LTS · one admin · users, passwords, `sudo`, groups, SSH keys, expiry |
| **Decisions** | [Section 9](#9-decisions) |

---

## 1. Summary

The admin signs in to the password manager and, for each registered Ubuntu machine, can:

- create, lock, unlock and delete local users, and set or rotate their passwords
- grant or remove `sudo` and other group memberships, set the login shell, and manage SSH public keys
- set account expiry and password-aging rules
- see what is actually on each machine, when someone changed a managed user by hand ("drift"), and a full audit log

A small agent installed on each machine does the work. It connects **out** to the app over HTTPS, so no inbound ports are opened on the machines and the server never holds SSH or root credentials.

The design keeps the app's existing security guarantee and extends it to the fleet. **Even if the app server or its database is completely compromised, the attacker can neither learn users' passwords nor make any change on a machine.** Two mechanisms provide this (both detailed in [Section 5](#5-security-design)):

1. **Changes are signed in the admin's browser.** The private signing key lives in the admin's encrypted vault, and every agent pins the matching public key at enrollment. A change the admin did not sign is rejected.
2. **Passwords are hashed and encrypted in the browser.** The browser encrypts each password hash directly to the target agent's key, so the server only ever relays ciphertext.

---

## 2. Requirements

### 2.1 Functional requirements

| ID | Requirement |
| --- | --- |
| **FR-1** | The admin can register a machine. The app generates a one-time enrollment command to run on the machine; the token in it expires after 1 hour and works only once. |
| **FR-2** | The admin can see each machine's name, Ubuntu version, agent version, online/offline status, last check-in time and sync status. |
| **FR-3** | The admin can remove a machine. Its agent stops receiving changes; users already created stay on the machine. |
| **FR-4** | Create a user: username, full name (GECOS), login shell, whether to create a home directory. |
| **FR-5** | Set a user's password. By default the app generates a strong password and saves it to the admin's vault as a login item (`alice@web-01`). The admin can instead type one (it must be at least 12 characters and pass the strength check). |
| **FR-6** | Force a password change at next login (`chage -d 0`). |
| **FR-7** | Grant or revoke `sudo` (membership of the `sudo` group). |
| **FR-8** | Add or remove membership of other groups (for example `docker`, `adm`). Only groups on the machine's allow-list can be used ([FR-20](#21-functional-requirements)). |
| **FR-9** | Create and delete app-managed groups (GID ≥ 1000). |
| **FR-10** | Add or remove SSH public keys (ed25519, ecdsa, rsa ≥ 3072 bits). Each key is validated before it is written. |
| **FR-11** | Set an account expiry date (`chage -E`), maximum password age and warning period (`chage -M`, `-W`). |
| **FR-12** | Lock a user. Locking blocks **both** password and SSH-key logins: the password is locked (`usermod -L`) **and** the account is expired (`chage -E 0`). Unlocking reverses both. |
| **FR-13** | Delete a user. The home directory is kept by default; the admin can choose to delete it, and to end the user's running sessions. |
| **FR-14** | Adopt an existing user (UID 1000–59999) so the app manages it from then on. The user's existing SSH keys and groups are kept unless the admin removes them. |
| **FR-15** | Each machine reports its real state (managed users, their groups, keys, lock and expiry, and a list of unmanaged human users). The app compares this with the desired state and shows per-user status: *In sync*, *Pending*, *Failed (reason)* or *Drift*. |
| **FR-16** | When drift is detected, the admin chooses: **Re-apply** (overwrite the machine) or **Accept** (update the desired state to match the machine). The app never silently overwrites local changes. |
| **FR-17** | Rotate a user's password: generate a new one, update the vault item, and apply it. |
| **FR-18** | An audit log records every change (who, when, machine, user, before/after, outcome) and every enrollment or removal. It can be filtered by machine and user. Entries cannot be edited or deleted through the app. |
| **FR-19** | Bulk action: apply one user definition (for example "create `deploy` with these keys") to several machines at once. |
| **FR-20** | Local safety settings on each machine, in `/etc/pm-agent/agent.conf` (INI format, read with Python's standard `configparser`) and editable only by root on that machine: allowed groups, allowed shells, and a list of usernames the agent must never touch. |

### 2.2 Non-functional requirements

| ID | Requirement |
| --- | --- |
| **NFR-1 Security** | Compromise of the server or database must not allow running commands on machines, changing users, or learning passwords ([Section 5](#5-security-design)). |
| **NFR-2 Safety** | The agent never modifies `root`, system accounts (UID < 1000 or ≥ 60000), users on the local deny-list, or users the app does not manage. |
| **NFR-3 Latency** | A change normally reaches a machine within 60 seconds (30-second polling plus random jitter). |
| **NFR-4 Resilience** | Machines can be offline. Changes queue on the server and apply when the agent reconnects. The agent retries with exponential backoff. |
| **NFR-5 Footprint** | The agent uses only packages from Ubuntu's main archive (`python3`, `python3-cryptography`, `passwd`, `openssh-client`), uses < 50 MB of memory, and has no listening ports. |
| **NFR-6 Scale** | At least 500 machines per admin account with the current single-server deployment. |
| **NFR-7 Auditability** | Every requirement above maps to at least one automated test ([Section 7](#7-test-plan)). |
| **NFR-8 Compatibility** | Ubuntu 22.04 LTS and 24.04 LTS, on amd64 and arm64. |

### 2.3 Out of scope for v1

Multiple admins, roles, and approval workflows · non-Ubuntu distributions · LDAP/Active Directory/SSSD · custom `sudoers` rules (v1 grants sudo only through the `sudo` group) · real-time push (polling only) · managing the agent's own upgrades from the UI.

---

## 3. Architecture

```mermaid
flowchart LR
    subgraph Browser["Admin's browser"]
        UI[React UI]
        K["Vault key + admin signing key<br/>(in memory only)"]
    end
    subgraph Server["App server"]
        API[FastAPI]
        DB[(PostgreSQL)]
    end
    subgraph Host["Each Ubuntu machine"]
        AG["pm-agent<br/>(systemd, root)"]
        OS["/etc/passwd, shadow,<br/>group, ~/.ssh"]
    end

    UI -- "signed desired state +<br/>encrypted password hashes" --> API
    API --- DB
    AG -- "HTTPS poll (outbound only)" --> API
    AG -- "useradd / usermod / chpasswd -e /<br/>gpasswd / chage" --> OS
```

**Model: desired state with a generation number.** For each machine, the server stores a *desired-state document*: the complete list of users and groups the app manages there.

- Every edit the admin makes produces a new document with `generation + 1`, signed in the browser.
- The agent polls. When it sees a newer generation it verifies the signature, works out the difference from what is actually on the machine, applies it, and reports the results.
- On every poll the agent also reports the machine's real state, which is how drift is detected.

A desired-state model was chosen over a queue of individual commands. It is idempotent (re-applying is always safe), copes naturally with machines that were offline, and makes drift detection a straightforward comparison.

### 3.1 Desired-state document

The document is stored and transmitted as the exact signed bytes; the agent verifies the signature over those bytes before parsing them.

```json
{
  "v": 1,
  "host_id": "8f0c…",
  "generation": 42,
  "issued_at": "2026-11-28T10:15:00Z",
  "groups": [{ "name": "deployers", "gid": null }],
  "users": [
    {
      "name": "alice",
      "gecos": "Alice Doe",
      "shell": "/bin/bash",
      "create_home": true,
      "adopted": false,
      "locked": false,
      "sudo": true,
      "groups": ["docker", "deployers"],
      "ssh_keys": ["ssh-ed25519 AAAAC3… alice@laptop"],
      "account_expires": "2027-06-30",
      "password": {
        "id": "p-7d1e…",
        "sealed_hash": "v1.<ephemeral pubkey>.<iv>.<ciphertext>",
        "force_change": true,
        "max_days": 90,
        "warn_days": 7
      }
    }
  ]
}
```

- `password.id` changes only when the admin sets a new password, so the agent re-applies a password only when it actually changed.
- `sealed_hash` is the password's SHA-512-crypt hash, encrypted to this machine's agent key. Only that agent can open it.
- Deletions: a user removed from `users` is deleted by the agent, using the options recorded with that change.

As built in milestone 2, `v: 1` carries only what M2 manages: `name`, `gecos`, `shell`, `create_home`, `locked` and `password` (`id`, `sealed_hash`, `force_change`) per user, plus `deleted`: `[{name, remove_home, kill_sessions, since}]`, the options for each pending deletion, kept until the machine has applied it. Milestone 3 adds `v: 2`. Every field is required (agents reject missing and unknown ones):

- top level: `groups: [{name, gid}]`, the groups the app creates (`gid` 1000–59999, or `null` for the next free one);
- per user: `sudo` (bool), `groups` (sorted, no duplicates, never `sudo`), `ssh_keys` (up to 100 `authorized_keys` lines: Ed25519, ECDSA or RSA ≥ 3072 bits, security-key variants allowed, no options), `expires` (`YYYY-MM-DD` or `null`), `max_days` (1–99999 or `null` for no maximum) and `warn_days` (0–99999 or `null` for the default of 7).

Compared with the sketch above, ageing moved out of `password` (it applies whether or not the app set the password) and `account_expires` became `expires`. Agents 0.3+ and the server accept both versions, and a `v: 1` document may not carry `v: 2` fields. The browser reads a stored `v: 1` document as `v: 2` with no access settings. Agents before 0.3 refuse `v: 2` with "unsupported document version", and the machine page asks for an agent upgrade.

Milestone 4 adds `v: 3`, which adds `adopted` (bool: take over an existing user rather than create one) and `reapply` (a generation number or `null`) per user, and `reapply` per group. The agent re-applies a user or group in full once each time `reapply` changes ([8.4](#84-milestone-4-implementation-notes)). The browser publishes the lowest version that can express the document: `v: 2` unless some user is adopted or some `reapply` is set. Machines on agent 0.3 keep working until one of those features is used for them. Agents 0.4+ and the server accept all three versions, and a document below `v: 3` may not carry `v: 3` fields.

### 3.2 Flows

**Enrollment** (mutual key pinning, like SSH host keys):

```mermaid
sequenceDiagram
    actor Admin
    participant B as Browser
    participant S as Server
    participant A as Agent (on machine)
    Admin->>B: Add machine "web-01"
    B->>S: create enrollment token
    S-->>B: token (1 h, single use)
    B-->>Admin: command incl. token + admin key fingerprint
    Admin->>A: sudo pm-agent enroll --server URL --token T --admin-key SHA256:ab…
    A->>A: generate agent keypair, pin admin key fingerprint
    A->>S: enroll(token, admin key fingerprint, agent public key, hostname, os)
    S->>S: fingerprint matches the account's key? (otherwise reject; token not used up)
    S-->>A: host_id + agent bearer token + admin public key
    A->>A: check the returned key against the pinned fingerprint
    A-->>Admin: prints agent key fingerprint SHA256:cd…
    Admin->>B: confirm fingerprint matches what the machine printed
    B->>S: mark machine trusted (signed)
```

The final confirmation step matters. Without it, a compromised server could hand the browser its own key in place of the agent's, and then read the password hashes.

**Making a change:**

1. The admin edits a user in the UI.
2. If a new password is set, the browser generates it, saves it to the vault, computes the SHA-512-crypt hash, and encrypts the hash to the agent's pinned public key.
3. The browser fetches the current document, checks the admin's own signature on it, applies the edit, sets `generation + 1`, signs it, and uploads it.
4. The server checks the signature and structure, stores the document, and writes an audit entry with a readable before/after diff (everything except passwords is readable to the server).
5. On its next poll the agent downloads the document, verifies it, applies the changes, and reports each user's result. The UI updates the status.

---

## 4. Components

### 4.1 Server (FastAPI): new data model

| Table | Purpose |
| --- | --- |
| `admin_signing_keys` | Admin's public signing key (ECDSA P-256) and fingerprint. The private key (with a copy of the public key) is encrypted in the browser with the admin's vault key and stored here. The browser refuses to use a public key that doesn't match its encrypted copy. |
| `hosts` | Owner, display name, hostname, OS, agent version, agent public key and fingerprint, hash of the agent's bearer token, `trusted_at`, `last_seen_at`, `applied_generation`, status. |
| `enrollment_tokens` | Hash of the token, owner, `expires_at`, `used_at`. |
| `host_states` (M2) | One row per generation: signed document, signature, author, created time. Kept as history for audit and rollback. |
| `host_reports` | Latest report per machine: applied generation, per-user results, real state (inventory). |
| `audit_events` | Append-only: actor, action, machine, target user, diff (JSON), outcome, request ID, time. A database trigger rejects `UPDATE` and `DELETE`. |

**API.** These endpoints are for the admin; they use the existing session auth and the existing per-IP rate limits:

| Method & path | Purpose |
| --- | --- |
| `POST /api/hosts/enrollment-tokens` | Create a one-time enrollment token |
| `GET /api/hosts`, `GET /api/hosts/{id}` | List machines, show one (with latest report) |
| `POST /api/hosts/{id}/trust` | Admin confirms the agent key fingerprint |
| `DELETE /api/hosts/{id}` | Remove a machine |
| `GET /api/hosts/{id}/state` | Current signed document |
| `PUT /api/hosts/{id}/state` | Upload a new signed document (must be exactly the current generation + 1) |
| `GET /api/audit` | Audit log, filterable |
| `PUT /api/signing-key` | Register the admin's public signing key (first use only) |

**Agent endpoints.** These use a separate per-machine bearer token and a separate rate limit:

| Method & path | Purpose |
| --- | --- |
| `POST /api/agent/enroll` | Exchange an enrollment token for `host_id` and an agent token |
| `GET /api/agent/state` | Latest signed document (`304 Not Modified` if unchanged) |
| `POST /api/agent/report` | Results and real state |

### 4.2 Agent (`pm-agent`)

- **Runtime:** Python 3.10+ standard library plus `python3-cryptography`, so it installs with `apt` and has no `pip` dependencies.
- **Packaging:** a `.deb` (architecture `all`) built in CI. It contains `/usr/lib/pm-agent/`, the `/usr/sbin/pm-agent` CLI, a systemd unit, and `/etc/pm-agent/agent.conf`. Until then, `agent/install.sh` installs the same files from a source checkout.
- **Privileges:** runs as root, because it has to. The systemd unit is sandboxed as far as user management allows: `ProtectKernel*`, `PrivateTmp`, `NoNewPrivileges`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, and `ProtectSystem=strict` with write access only to `/etc` (passwd, shadow, group, gshadow and their lock and backup files), `/home`, `/var/mail` and `/var/lib/pm-agent`.
- **State on disk:** `/var/lib/pm-agent/` (mode 0700) holds the agent private key, the pinned admin key, the last applied generation, and the list of managed users and groups.

**How it applies changes** (the rules every change must pass):

1. Verify the ECDSA signature against the pinned admin key. Check that `host_id` matches this machine and that `generation` is greater than the last one applied. Anything else is rejected and reported.
2. Validate each entry:
   - usernames match `^[a-z_][a-z0-9_-]{0,31}$`
   - the username is not on the reserved or deny-list
   - shells are listed in `/etc/shells` and allowed by the local config
   - groups are on the local allow-list
   - SSH keys are checked with `ssh-keygen -l`
3. Refuse to create a user that already exists unless `adopted: true`. Refuse to touch any user with UID < 1000 or ≥ 60000.
4. Plan the steps needed, then run them one user at a time. Commands are run as argument lists, never through a shell. Password hashes go to `chpasswd -e` on stdin, so they never appear in the process list.
5. Write SSH keys safely:
   - `authorized_keys` is written **as the target user** (privileges dropped with `setpriv`), to a temporary file that is then renamed into place
   - this stops symlink tricks in a user's home directory from overwriting system files
   - keys are kept between `# BEGIN pm-agent` / `# END pm-agent` markers, so keys the user added outside the markers are preserved
6. Report each user's outcome. If one user fails, the others are still applied.

**Polling:** every 30 seconds with ±20 % jitter, exponential backoff when errors occur, and a full real-state report at least every 5 minutes.

### 4.3 Frontend (React)

- **Servers page:** machines list with status badges (online/offline, in sync, pending, drift, failed) and an *Add machine* wizard (enrollment command, then fingerprint confirmation).
- **Machine detail:** users table showing sudo, groups, key count, expiry, locked and status, plus an *Unmanaged users* panel with an *Adopt* button.
- **User dialog:** identity, password (*Generate & save to vault*, or *Set manually*), sudo toggle, groups, SSH keys, expiry, lock and delete.
- **Audit log page.**
- **New crypto code in `src/lib/`:**
  - SHA-512-crypt (with test vectors that must match Ubuntu's `openssl passwd -6`)
  - sealing a hash to the agent's key (ECDH P-256 → HKDF-SHA256 → AES-256-GCM)
  - ECDSA P-256 signing
  - all of it uses Web Crypto, with no new dependencies

---

## 5. Security design

### 5.1 Keys

| Key | Where it lives | Who can use it |
| --- | --- | --- |
| Admin signing key (ECDSA P-256) | Private key in the admin's encrypted vault. Public key on the server and pinned on every agent. | Only the admin's unlocked browser |
| Agent key (ECDH P-256) | Private key in `/var/lib/pm-agent` on the machine. Public key on the server, confirmed by the admin through the fingerprint. | Only that machine's agent |
| Agent bearer token | Hash on the server, token on the machine | Identifies the agent for polling. Grants **no** power to change anything. |

### 5.2 Threat model

| Threat | Mitigation |
| --- | --- |
| Server or database compromised: attacker tries to add an SSH key with sudo, or a new user | Agents accept only documents signed by the pinned admin key. The server has no signing key. |
| Server compromised: attacker tries to read new passwords | The browser encrypts hashes to each agent's key. The server never has the plaintext, the hash, or the key to open it. |
| Server swaps in its own agent key at enrollment | The admin confirms the fingerprint the machine prints before the machine is trusted. |
| Replaying an older document (for example, to re-grant revoked sudo) | The agent rejects any generation ≤ the last applied one and any document for a different `host_id`. |
| Server withholds an update (for example, a revocation never delivered) | **Not fully preventable.** The UI shows each machine's applied generation and highlights machines that are behind. |
| Stolen agent token | The thief can see that machine's desired state (usernames, public keys) and send fake reports. They cannot change the machine. The token can be rotated, or the machine removed. |
| Malicious document fields (command or path injection) | Strict validation, commands run as argument lists only, local allow and deny lists, UID range limits. |
| Symlink attacks through user-writable home directories | SSH key files are written as the target user, with atomic rename. |
| Admin's browser or vault compromised | Out of scope: that is the trust root. Mitigations are a strong master password and the auto-lock. |
| Server or stolen agent token fakes a report so that the admin **accepts** drift or **adopts** a user with the attacker's SSH key or `sudo` | Reports are not signed, so the values the app offers to accept or adopt may be fake. Nothing applies until the admin signs it. The drift and adopt dialogs show every value that will be signed, with SSH keys by fingerprint and comment, so a key the admin doesn't recognize can be seen and removed first. **Re-apply** is always safe, because it only re-asserts what the admin already signed. |
| Admin locks themselves out of a machine | The agent never touches unmanaged users (such as the machine's original admin account) or anything on the local deny-list. |

### 5.3 Sign-in modes

- **Password mode** (email + master password): every guarantee above holds.
- **Platform (WorkflowHub) mode:** the server holds every vault key, so vaults are not zero-knowledge there. Machine management is available to the **admins** listed in `PM_ADMIN_EMAILS` (decision Q1, revised). The admins share one machine fleet and one signing key. That key is encrypted in the browser with a key derived from a separate **signing passphrase** (PBKDF2-SHA256, 600,000 iterations), not with a vault key, so the database plus `PM_SECRET_KEY` is not enough to sign changes. Machines still accept only signed documents.
  - What this does **not** protect against: a server that is compromised while admins use it can send the browser modified JavaScript that captures the passphrase. In password mode the same is true of the master password, but here the server also holds every vault key. Treat the WorkflowHub deployment as trusted infrastructure.
  - The agent API (`/api/agent/*`) must reach the app without WorkflowHub's sign-in gate in front of it, because agents have no platform session. The gate turned out to redirect every request without a browser session, so the WorkflowHub upload runs without it (`PM_PLATFORM_GATE=false`). That puts the whole app, not just the agent API, directly on the internet. Every route already checked its own session or token, so the gate was a layer in front, never the access control. Check after each deployment that `/api/agent/state` answers `401`, not a redirect (README, *WorkflowHub deployment*).

---

## 6. Ubuntu operations reference

| Action | Command (run as an argument list, never a shell) |
| --- | --- |
| Create user | `useradd --create-home --shell <shell> --comment <gecos> <name>` |
| Set password | `chpasswd -e` with `<name>:<hash>` on stdin |
| Force change | `chage -d 0 <name>` |
| Aging | `chage -M <max> -W <warn> <name>` |
| Expiry | `chage -E <YYYY-MM-DD or -1> <name>` |
| Lock / unlock | `usermod -L <name>` + `chage -E 0 <name>` / `usermod -U <name>` + restore expiry |
| Groups (exact set) | `usermod -G <comma list> <name>` (`sudo` included when enabled) |
| Managed group | `groupadd <name>` / `groupdel <name>` |
| Delete | `pkill -KILL -u <name>` (optional), `userdel [--remove] <name>` |
| Real state | `getent passwd`, `getent group`, `chage -l`, `passwd -S`, `authorized_keys` contents |

---

## 7. Test plan

| Level | What | Tooling |
| --- | --- | --- |
| Unit (agent) | Signature, replay and `host_id` checks; validation rules; planning the difference between desired and real state; deny/allow lists; managed key block in `authorized_keys`. Uses a fake command runner. | pytest |
| Unit (frontend) | SHA-512-crypt test vectors; seal/open round-trip; sign/verify; building documents | vitest |
| Unit (server) | Enrollment token expiry and single use; generation must be exactly +1; signature check; audit entries cannot be changed; data isolated between accounts | pytest + Postgres |
| Integration | The real agent inside `ubuntu:22.04` and `ubuntu:24.04` containers against a test server. Covers every FR-4 … FR-17 action, checked through `/etc/shadow`, `getent`, `chage -l`, and **real SSH logins** (key works; locked user denied; expired user denied). | pytest + Docker, in CI |
| Security | Tampered, unsigned, replayed and wrong-host documents rejected. Attempts on `root` or UID < 1000 rejected. Symlinked `~/.ssh` not followed. Shell metacharacters in every field rejected. Fake agent key caught by the fingerprint step. | pytest (agent + server) |
| Manual acceptance | On a real Ubuntu VM: enroll, create a sudo user, log in by password and by key, rotate the password, lock, delete. | Checklist in the release notes |

Each test is tagged with the FR/NFR ID it covers, so coverage can be traced to the requirements.

---

## 8. Delivery plan (SDLC phases 3–6)

Each milestone ends with passing CI, a demo on a real Ubuntu VM, and your sign-off before the next one starts.

| Milestone | Scope | Requirements |
| --- | --- | --- |
| **M1: Machines & visibility** ✅ done | Data model and migrations, audit log, admin signing key setup, enrollment with fingerprint confirmation, agent skeleton (polling, real-state reports), Machines and Activity pages (read-only) | FR-1–3, FR-18, NFR-4–5 |
| **M2: Users & passwords** ✅ done | Signed documents end to end; create, lock, unlock and delete users; shell; passwords (generate, save to vault, SHA-512-crypt, sealing); force change; rotation | FR-4–6, FR-12–13, FR-17 |
| **M3: Access** ✅ built, awaiting sign-off | `sudo`, groups and managed groups, SSH keys, expiry and aging, local safety settings | FR-7–11, FR-20 |
| **M4: Drift, adoption, release** ✅ built, awaiting sign-off | Drift detection and resolution, adopting existing users, bulk apply, `.deb` packaging in CI, operator docs | FR-14–16, FR-19 |
| **WorkflowHub roles** ✅ built, awaiting sign-off | Platform mode: admins and users, admins open and edit every vault, read-only passwords given to users, machine management for admins behind a signing passphrase | Q1 (revised) |

**Deployment:** the server ships through the existing Docker/Caddy stack. The agent is installed with `sudo apt install ./pm-agent_<version>_all.deb`, followed by the enrollment command from the UI. Machines only need outbound HTTPS access to the app URL.

**Maintenance:** offline-machine indicators, agent token rotation, agent upgrades by installing the new `.deb`, and `apt remove` / `apt purge pm-agent` (which leave the managed users on the machine). The [operator guide](agent-operations.md) covers all of these.

---

### 8.1 Milestone 1 implementation notes

What was built, and where it differs in detail from the design above:

| Area | Where | Notes |
| --- | --- | --- |
| Server | `backend/app/routers/hosts.py`, `routers/agent.py`, `fleet_crypto.py`, `audit.py` | Migration `20261128_8130ca273469` adds `admin_signing_keys`, `hosts`, `enrollment_tokens`, `host_reports` and `audit_events` with its append-only trigger. `host_states` arrives with signed documents in M2. Agent tokens start with `pma_`, enrollment tokens with `pme_`, which helps secret scanners. |
| Agent | `agent/pm_agent/` | `pm-agent enroll`, `run` and `status`. Python 3.10+ standard library plus `python3-cryptography`. The HTTP client refuses redirects, so the agent token can never be forwarded to another host. Exit code 78 when the machine was removed (systemd does not restart-loop). |
| Agent sandbox | `agent/packaging/pm-agent.service` | M1 only reads, so `/etc` and `/home` are read-only and the only capability is `CAP_DAC_READ_SEARCH` (to read `~/.ssh/authorized_keys`). M2 widens exactly what user management writes. |
| Browser | `frontend/src/lib/fleet.ts`, `components/Machines.tsx`, `MachineDialog.tsx`, `AddMachineDialog.tsx`, `Activity.tsx` | The admin types or pastes the fingerprint the machine printed, rather than just looking at it. Every machine's trust signature is re-checked in the browser on each load, and a machine whose key changed is shown as **Key changed**. |
| Enrollment | | The agent sends the admin fingerprint from its command. An honest server rejects a mismatch before using up the token, so a mistyped command leaves nothing behind. |
| Tests | `backend/tests/test_hosts.py`, `agent/tests/`, `agent/e2e/`, `frontend/src/lib/fleet.test.ts` | Agent unit tests run inside `ubuntu:22.04` and `ubuntu:24.04` with Ubuntu's own Python packages. The end-to-end test runs the real server and the real agent (installed with `install.sh`) in both releases. Cross-language test vectors check that browser, server and agent agree on fingerprints and signature format. |

### 8.2 Milestone 2 implementation notes

| Area | Where | Notes |
| --- | --- | --- |
| Documents | `backend/app/desired_state.py`, `agent/pm_agent/document.py`, `frontend/src/lib/hostState.ts` | The browser signs `pm:state:v1
` + the exact JSON text. The server verifies the signature and structure, requires the generation to be exactly the previous one + 1, and audits what changed (never hashes). The agent verifies again, refuses other machines' documents and any generation not newer than the one applied (replays), and skips the document it already has. A refused document is reported once. Migration `20261128_4e6c74e7b29d` adds `host_states`, `hosts.desired_generation` and `host_reports.results`. Authorship is recorded in the audit log rather than in `host_states`. |
| Passwords | `frontend/src/lib/sha512crypt.ts`, `seal.ts` | SHA-512-crypt with 50,000 rounds (10x the Linux default), computed in the browser with a synchronous SHA-512, tested against glibc's output. The hash is sealed with ECDH P-256 + HKDF-SHA256 + AES-256-GCM to the machine's agent key, bound to machine, username and password id. The browser seals only to a key whose trust signature it has verified. Generated passwords are always saved to the vault as `user@machine`; typed ones by choice. The vault entry is saved first and undone if publishing fails. |
| Applying | `agent/pm_agent/users.py`, `runner.py`, `seal.py` | Only users the agent created are changed or deleted, matched by name and UID. Only settings that changed since the last applied document are applied, so a hand-made change to one setting is not overwritten by an edit to another (drift handling is M4). Commands run without a shell, with a fixed environment, and the hash goes to `chpasswd --encrypted` on stdin. Lock = `usermod --lock` + `chage --expiredate 0`. Before deleting, the agent checks `/proc` itself, because `userdel`'s logged-in check silently passes where it can't inspect processes. Each step is saved as it succeeds, and failures are retried from the saved document every report interval. |
| Agent sandbox | `agent/packaging/pm-agent.service` | Read-write: `/etc`, `/home`, mail spools, `/var/log` and lastlog. Capabilities: exactly what `useradd`, `usermod`, `chpasswd`, `userdel` and `pkill` need. |
| Browser | `components/MachinePage.tsx`, `UserDialog.tsx` | A machine opens as a page: managed users with *Active / Locked* and *Pending / Failed / Not on machine*, actions (edit, new password, lock/unlock, delete with keep-home and end-sessions options), the other users read-only, and recent activity. If someone else published first (409), the page reloads and asks to retry. |
| Tests | `backend/tests/test_host_state.py`, `agent/tests/test_users.py`, `test_document_seal.py`, `test_service_documents.py`, `frontend/src/lib/*.test.ts`, `agent/e2e/test_users_e2e.py` | Agent tests run the real `useradd`, `usermod`, `chpasswd`, `chage` and `userdel` as root in Ubuntu 22.04 and 24.04. Vectors in both directions check that browser and agent seal identically and that glibc accepts the browser's hashes. The end-to-end test logs in over real SSH: the password works, a forced change is demanded, locking blocks both password and key logins, rotation replaces the password, and deleting a logged-in user ends their session and keeps the home directory. |

### 8.3 Milestone 3 implementation notes

| Area | Where | Notes |
| --- | --- | --- |
| Documents | `agent/pm_agent/document.py`, `backend/app/fleet_schemas.py`, `frontend/src/lib/hostState.ts` | Version 2 as in 3.1. The audit log names SSH keys by their SHA256 fingerprint and comment, never the key itself, and records `group.created` / `group.deleted`. `changes.applied` lists group results too. |
| Order of work | `agent/pm_agent/users.py` | Delete users → create the app's groups → apply users → delete the app's groups that are no longer wanted. A new group can therefore be used by a user in the same document, and a group is only deleted once its members are out of it. A group that is someone's primary group is not deleted, and the failure is reported. |
| Groups (FR-7–9) | `users.py` | A user may only be put in groups listed in `allowed_groups` in `/etc/pm-agent/agent.conf` (default `sudo, docker, adm, users`) or created by the app. Everything is checked before anything runs, so asking for `docker` on a machine without Docker fails that user without half-creating them. Membership is changed as a difference from the last applied document (`gpasswd --add` / `--delete`), so memberships added by hand stay. The app never creates or deletes a group named in `allowed_groups` or reserved. |
| SSH keys (FR-10) | `agent/pm_agent/sshkeys.py`, `frontend/src/lib/sshkeys.ts` | Browser, server and agent check the same rules, and the browser shows each key's fingerprint as `ssh-keygen -l` does. The agent writes only the block between `# BEGIN pm-agent` and `# END pm-agent` in `~/.ssh/authorized_keys`, keeping keys added by hand. It writes as the user (`setpriv --reuid/--regid --init-groups` running `python3 -I`), with `O_NOFOLLOW`. It refuses a `~/.ssh` that is a symlink or not owned by the user, and replaces the file atomically (mode 600; `~/.ssh` 700), so a user can't trick root into writing elsewhere. |
| Expiry and ageing (FR-11) | `users.py` | Locking and expiry are now separate. Lock is `usermod --lock`; the account's expiry date is `0` while locked, otherwise `expires` (or none). `max_days` → `chage --maxdays` (`-1`, no maximum, when `null`); `warn_days` → `chage --warndays` (7 when `null`). Users created by agent 0.2 are migrated by their first `v: 2` document. |
| Reports (FR-20) | `agent/pm_agent/inventory.py`, `service.py` | Inventory adds `groups` and `limits`. `groups` lists GIDs 1000–59999 except users' own groups, plus the allowed system groups that exist, each with its members and whether the app created it. `limits` lists `allowed_groups` and the allowed shells that are installed. The browser offers only those groups and shells, and greys out allowed groups the machine doesn't have. |
| Agent sandbox | `agent/packaging/pm-agent.service` | Adds `CAP_SETUID` and `CAP_SETGID`, for writing keys as the user. The unit must be reinstalled (`install.sh` does this) followed by `systemctl daemon-reload`. |
| Browser | `components/UserDialog.tsx`, `GroupDialog.tsx`, `MachinePage.tsx`, `Activity.tsx` | The user dialog gains an *Access* section: administrator (sudo), groups, SSH keys with fingerprints and per-line errors, account expiry, and password expiry with its warning. The machine page gains *Groups managed here*: create (with an optional GID), delete, members and status. The users table shows sudo, groups, key counts (keys added by hand in brackets) and expiry. |
| Tests | `agent/tests/test_users.py`, `test_sshkeys.py`, `test_document_seal.py`, `backend/tests/test_host_state.py`, `frontend/src/lib/sshkeys.test.ts`, `hostState.test.ts`, `agent/e2e/test_access_e2e.py` | Agent tests run the real `groupadd`, `gpasswd`, `chage` and `setpriv` in Ubuntu 22.04 and 24.04, including symlink attacks on `~/.ssh` and `authorized_keys`. Browser key parsing is checked against `ssh-keygen` output for every key type. The end-to-end test runs on both releases. A user gets sudo (used for real through `sudo -S`), an allowed group, and a group the app creates with a fixed GID. They log in with a managed key without any setup on the machine. A key and a group added by hand stay when the app's are removed. Once the expiry date has passed they can't log in at all, and they can again when it is cleared. The app's group is deleted once empty. The M2 end-to-end test still publishes `v: 1` documents, so those keep working. |

### 8.4 Milestone 4 implementation notes

| Area | Where | Notes |
| --- | --- | --- |
| Drift (FR-15) | `agent/pm_agent/drift.py`, `service.py` | Every report compares each managed user and group with the agent's record of what it last applied, not with the document. A setting that failed to apply is therefore reported as *Failed*, not as drift. Compared fields: existence, UID/GID (deleted and re-created by hand), full name, shell, lock, account expiry, password max and warn days, `sudo`, and the app's managed group members. Group memberships are compared both ways, but only for groups the app may manage (allowed or app-created). Keys are compared only inside the managed block. Passwords are never compared. Reports carry `inventory.drift = {users: {name: [{field, expected, actual}]}, groups: {…}}`. |
| Machine status | `backend/app/routers/agent.py`, `hosts.py` | Migration `20261128_b7d2e9f4a1c3` adds `host_reports.sync_status`, which is worked out from each report: *refused*, *failed*, *drift* or *synced* (in that order). The machines list adds *pending* whenever the desired generation is ahead of the applied one. Each user's or group's drift is audited once (`drift.detected`, actor `agent`), when it first appears or changes, and keys are logged by fingerprint. |
| Re-apply and Accept (FR-16) | `agent/pm_agent/users.py`, `frontend/src/lib/hostState.ts`, `components/DriftDialog.tsx` | Both publish the user with `reapply` set to the new generation. On seeing a new `reapply`, the agent forgets what it last applied for that user and enforces the whole document once. Memberships of manageable groups not in the document are removed; a user deleted by hand is re-created and given their password again. **Accept** first copies the machine's values into the document, so enforcing it changes nothing. A user or group replaced by hand (same name, new UID/GID) can only be **stopped managing**, which removes it from the document. The agent then forgets it without touching the stranger that now has the name. The audit log records "settings re-applied to the machine" and `group.reapplied`. |
| Adoption (FR-14) | `users.py`, `inventory.py`, `UserDialog.tsx`, `MachinePage.tsx` | Reports now include each local user's valid SSH keys (no options; up to 100 per user, 400 KB per report, otherwise `null`) and their password warn days, and `limits.protected` lists `never_touch`. **Adopt** fills the user dialog from that report. The admin can change anything, and the password is kept unless a new one is set. The agent refuses `adopted: true` for a user that doesn't exist, is outside UID 1000–59999 or is protected, and refuses to touch an existing user without it. Once adopted, adopted users are managed like created ones; their keys are moved into the managed block, while lines with options stay outside it. Audited as `user.adopted`. |
| Bulk apply (FR-19) | `frontend/src/components/BulkUserDialog.tsx`, `Machines.tsx` | **Add user to machines** creates or updates one user definition on several machines. Each machine gets its own sealed, signed document and, optionally, its own generated password saved as `user@machine`. Only machines whose trust signature verifies and whose agent is current are offered. Each one is checked against its own report (allowed groups and shells, groups present, username free or already managed) and skipped with a reason rather than half-applied. Results are shown per machine. |
| Packaging | `agent/packaging/build-deb.sh`, `packaging/debian/`, `.github/workflows/ci.yml` | `pm-agent_<version>_all.deb`, built with `dpkg-deb --root-owner-group` (no `debhelper` needed), installs to `/usr/lib/pm-agent` and `/usr/sbin/pm-agent`, with the unit in `/usr/lib/systemd/system` and `agent.conf` as a conffile. `postinst` moves aside a unit left in `/etc` by `install.sh`, then restarts an enrolled agent; `prerm` stops and disables it on removal; `purge` deletes `/var/lib/pm-agent`. CI builds the package, installs, upgrades and purges it in Ubuntu 24.04, and uploads it as `pm-agent-deb`. The end-to-end tests install the agent from the package. |
| Agent version | `agent/pm_agent/__init__.py` | 0.4.0. The machine page explains that agent 0.3 can't adopt users or report drift; everything else keeps working on it. |
| Tests | `agent/tests/test_drift.py`, `backend/tests/test_host_state.py`, `frontend/src/lib/hostState.test.ts`, `agent/e2e/test_drift_e2e.py` | Agent tests make real hand changes with `usermod`, `gpasswd`, `chage`, `userdel` and `groupdel` in Ubuntu 22.04 and 24.04. They check each one is reported and left alone, then that re-apply, accept, re-create and stop managing all end with no drift. In the end-to-end test, an admin finds shell and `sudo` changed by hand, re-applies, then accepts a later change; re-creates a deleted user, who can log in with the same password; and adopts a hand-made user with their key, then takes the key away. |

### 8.5 WorkflowHub roles implementation notes

Requested on 2026-12-01: in platform mode, users can only read their own passwords, and admins can see and control everything.

| Area | Where | Notes |
| --- | --- | --- |
| Roles | `backend/app/roles.py`, `config.py` | Password mode: every account is its own `owner`. Platform mode: `admin` if the account's WorkflowHub email is in `PM_ADMIN_EMAILS` (comma-separated, case-insensitive), otherwise `user`. The role is checked on every request, against the email that WorkflowHub last sent, so removing someone from the list takes effect on their next request. Sign-in returns the role so the browser can show the right sections. |
| Shared fleet | `roles.py`, `routers/hosts.py` | In platform mode the machines, enrollment tokens, signing key and audit log belong to one internal organization account (`platform_id` `__organization__`), not to whichever admin created them. WorkflowHub ids starting with `__` are refused at sign-in. Every audit event records the admin's email (`audit_events.actor_email`), and Activity shows it. Users get 403 on all of `/api/hosts`, `/api/signing-key` and `/api/audit`. |
| Signing passphrase | `frontend/src/lib/fleet.ts`, `crypto.ts`, `components/Machines.tsx` | The first admin chooses it (at least 12 characters, with the strength meter). The private key is encrypted with AES-256-GCM under a PBKDF2-SHA256 key (600,000 iterations, random salt), and the server stores only the ciphertext, salt and iteration count. Each admin enters the passphrase once per page load; it is never sent to the server or stored. The server requires the passphrase fields in platform mode and refuses them in password mode. |
| Admin vault access | `backend/app/routers/admin.py`, `components/Users.tsx` | **Users** lists everyone who has signed in, with their counts. Opening a vault fetches that user's vault key and items (`vault.opened` in the audit log). The admin's browser decrypts, and encrypts any changes with the user's key, so items stay in the same format. Creating, changing and deleting items are audited (`vault.item_created`, `vault.item_updated`, `vault.item_deleted`) without any item content. |
| Read-only passwords | `vault_items.assigned_by`, `routers/vault.py`, `EntryDialog.tsx`, `EntryRow.tsx` | An item an admin gives a user is marked with the admin's email. The user sees it with a *From admin* badge and can read and copy it; the vault API refuses to change or delete it (403). Admins choose per item whether it is read-only. |
| Machine passwords | `frontend/src/lib/assign.ts`, `UserDialog.tsx`, `MachinePage.tsx` | When setting a Linux user's password, an admin can **give** it to one platform user. The copy is tagged `machine:<host id>:<username>` (`vault_items.assigned_ref`), so a new password replaces it, giving it to someone else moves it, and deleting the Linux user removes it. |
| Agents | `routers/agent.py` | The agent API now runs in both modes. Agents authenticate with their own tokens, never with a platform session. |
| Without the gate | `routers/platform_auth.py`, `frontend/src/lib/session.ts`, `components/PlatformScreen.tsx`, `workflow/docker-compose.yml` | `PM_PLATFORM_GATE=false` makes `/api/auth/platform-config` answer `sso_enabled: false` (and `platform: true` for our frontend). People arrive with `#sso_token` from WorkflowHub's **Open**, or sign in with their WorkflowHub email and password (`POST /api/auth/platform-login`, which calls the auth service's `/users/login` and is rate-limited like other sign-ins). A tab keeps its app session token in `sessionStorage`, so a reload resumes it (`GET /api/auth/platform-session`); the WorkflowHub token is never stored. A newer WorkflowHub token replaces the saved session and ends the old one. Without the gate there is a **Sign out** button, which ends the session on the server. |
| Migration | `20261201_c3a8f1d6e2b9` | Adds `vault_items.assigned_by` and `assigned_ref`, `admin_signing_keys.kdf_salt` and `kdf_iterations`, and `audit_events.actor_email`. |
| Tests | `backend/tests/test_platform_roles.py`, `test_platform.py`, `frontend/src/lib/assign.test.ts`, `fleet.test.ts`, `platformSession.test.ts` | Roles from the configured emails (and following a changed email), 403 for users everywhere admin-only, one fleet shared by two admins with each one named in the audit log, passphrase rules per mode, admins reading and editing a vault with every step logged, read-only items, users unable to mark their own items, reserved ids, giving, moving and taking back a machine password, and, without the gate: email and password sign-in, resuming after a reload, ending at sign-out or the idle limit, and a new WorkflowHub token taking over. |

## 9. Decisions

Answered by the admin on 2026-11-28.

| # | Question | Decision |
| --- | --- | --- |
| Q1 | Which sign-in modes get this feature? | Originally **password mode only**. **Revised on 2026-12-01:** also platform (WorkflowHub) mode, for the admins in `PM_ADMIN_EMAILS`, with the signing key protected by a separate signing passphrase. Admins can read and edit all vaults; users have their own vault plus read-only passwords given to them ([Section 5.3](#53-sign-in-modes), [8.5](#85-workflowhub-roles-implementation-notes)). |
| Q2 | What happens on drift? | **Report and ask** (FR-16). The machine is never overwritten automatically. |
| Q3 | Default local allow-list of groups | `sudo`, `docker`, `adm`, `users`, plus app-managed groups |
| Q4 | Deleting a user | **Keep the home directory** by default |
| Q5 | Number of machines and network access | *Not answered. Assumed:* up to about 500 machines, each with outbound HTTPS access to the app URL. |
| Q6 | Typed-in passwords | **Allowed**, with a minimum of 12 characters and the strength check. Generated passwords stay the default. |
