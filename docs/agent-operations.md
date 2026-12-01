# pm-agent operator guide

For whoever installs and looks after `pm-agent` on Ubuntu machines. The design and threat model are in [linux-user-management.md](linux-user-management.md).

## What the agent does

`pm-agent` runs as a systemd service on each machine. It checks in with the password manager over HTTPS every 30 seconds (outbound only; it listens on no ports). It applies the users, passwords, `sudo` rights, groups, SSH keys and expiry the admin signed in the app, and reports the machine's real state.

It changes only:

- users and groups it created, or users the admin adopted;
- groups listed in `allowed_groups`, plus groups it created;
- the managed block of each user's `~/.ssh/authorized_keys` (between `# BEGIN pm-agent` and `# END pm-agent`).

It never touches `root`, system accounts (UID < 1000 or > 59999) or anyone listed in `never_touch`. It accepts only changes signed with the admin key pinned at enrollment, so even the app's server cannot change a machine.

Supported: Ubuntu 22.04 and 24.04 LTS, amd64 and arm64. Dependencies come from Ubuntu's main archive: `python3`, `python3-cryptography`, `passwd`, `procps` and `util-linux`.

## Install

1. Build the package from a checkout of the repository (any Ubuntu machine with `dpkg-deb`), or download `pm-agent-deb` from the latest CI run:

   ```bash
   sh agent/packaging/build-deb.sh          # writes agent/dist/pm-agent_<version>_all.deb
   ```

2. Copy it to the machine and install it:

   ```bash
   sudo apt install ./pm-agent_0.4.0_all.deb
   ```

3. In the app, open **Machines → Add machine** and run the `sudo pm-agent enroll …` command it shows on the machine. The command works once and expires after an hour.
4. Type the **agent key fingerprint** the command printed into the app. Like accepting an SSH host key, this is what stops a compromised server from putting its own key in the machine's place.
5. Start the agent: `sudo systemctl enable --now pm-agent`.

Without the package, `sudo ./install.sh` in the `agent/` folder installs the same files from a checkout. If you move such a machine to the package later, installing the package moves the old unit file out of the way.

## Local settings: `/etc/pm-agent/agent.conf`

Only root on the machine can change this file, and the app can never ask for more than it allows. Package upgrades keep your changes. Restart the agent after editing it: `sudo systemctl restart pm-agent`.

| Setting | Default | Meaning |
| --- | --- | --- |
| `[agent] poll_seconds` | `30` | How often to check in (10–3600). |
| `[agent] report_every_seconds` | `300` | Send a full report at least this often. A failed change is retried this often. |
| `[agent] ca_file` | (none) | Extra CA bundle, for a server certificate from a private CA. |
| `[agent] allow_insecure_http` | `false` | Development only: allow an `http://` server. |
| `[safety] allowed_groups` | `sudo, docker, adm, users` | Groups users may be added to, besides the app's own groups. Remove `sudo` here to stop the app granting it at all. |
| `[safety] allowed_shells` | `/bin/bash, /bin/sh, /usr/bin/bash, /usr/bin/zsh, /usr/bin/fish` | Login shells the app may set. Each must also be listed in `/etc/shells`. |
| `[safety] never_touch` | (none) | Users the app may never change or adopt, such as the machine's own admin account. |

The app reads these limits from the agent's reports. It offers only the groups and shells a machine allows, and doesn't offer to adopt protected users.

## Day to day

| Task | Command |
| --- | --- |
| Is it running? | `systemctl status pm-agent` |
| What did it do? | `journalctl -u pm-agent` (add `-f` to follow) |
| Enrollment, applied generation, managed users | `sudo pm-agent status` |
| Version | `pm-agent --version` (also shown on the machine's page in the app) |

Each machine's page in the app shows the status of every managed user:

| Status | Meaning | What to do |
| --- | --- | --- |
| *Active* / *Locked* | Applied and as expected. | Nothing. |
| *Pending* | Waiting for the machine to check in and apply. | Offline machines apply their changes when they come back. |
| *Failed* | The machine couldn't apply the change; hover for the reason. | Fix the cause (for example, a group missing on the machine) and save again. The agent retries every `report_every_seconds`. |
| *Changed on machine* | Someone changed the user on the machine, outside the app (drift). | Choose **Review** (see below). |
| *Not confirmed* | The machine has the user but its agent doesn't report it as managed. | Usually an old agent process is still running after an upgrade: check `pgrep -af pm-agent`. |

The machines list shows the same at machine level: *Pending*, *Failed*, *Refused* (the machine rejected the whole document; its page says why) and *Changed on machine*.

## Drift: changes made on the machine by hand

The agent compares each managed user and group with what it last applied. It reports the differences: name, shell, lock, expiry, password ageing, `sudo` and allowed groups (both added and removed), and the app's SSH keys. It also reports users and groups that were deleted, or deleted and re-created. Passwords are not compared, since users change their own. Keys a user adds outside the managed block are theirs, and are not drift.

Nothing is overwritten automatically. **Review** shows each difference, and you choose:

- **Re-apply the app's settings**: change the machine back. Memberships of allowed groups that were added by hand are removed. A deleted user is re-created with their password from the app.
- **Keep the machine's values**: update the app to match the machine.
- **Stop managing**: for users or groups that were deleted, or replaced by a new one with the same name. The app forgets them and changes nothing on the machine.

Every detected change is in **Activity** (`drift.detected`), along with what you chose.

## Adopting existing users

Users created before the agent, or by hand, are listed under *Other users on this machine*. **Adopt** fills in their current settings, allowed groups and SSH keys, and you can change any of them before confirming. Their password is kept unless you set a new one.

Once adopted, the app manages them like the users it created. Their existing keys move into the managed block, so you can remove them in the app later. Keys with options (such as `from=` or `command=`) are left where they are, untouched.

Adopting and drift reports need agent 0.4.0 or later.

## Upgrade

```bash
sudo apt install ./pm-agent_<new version>_all.deb
```

An enrolled, running agent restarts on the new version. Your `agent.conf` and the enrollment in `/var/lib/pm-agent` are kept.

For a machine installed with `install.sh`, copy the new `agent/` folder, run `sudo ./install.sh`, then `sudo systemctl daemon-reload && sudo systemctl restart pm-agent`.

The machine's page warns when its agent is too old for something the app uses. Version 0.3 is needed for `sudo`, groups, keys and expiry; 0.4 for adoption and drift.

## Remove

1. In the app, open the machine and choose **Remove machine**. Its agent token stops working.
2. On the machine:

   ```bash
   sudo apt purge pm-agent    # or "apt remove" to keep agent.conf and the enrollment
   ```

`purge` deletes `/var/lib/pm-agent`, which holds the agent's private key. Users and groups the agent created stay on the machine, with their home directories; delete them in the app first if they should go too.

## Back up and restore

`/var/lib/pm-agent` holds the agent's private key, which no one else has a copy of. Restoring a machine from a backup that includes this folder keeps its enrollment. If the folder is lost, enroll the machine again (**Add machine**) and remove the old entry. Users already on the machine are not affected, but the new enrollment doesn't manage them until you adopt them.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `systemctl status` shows the service skipped ("start condition failed") | Not enrolled yet: run the enrollment command. |
| Exit status 78 in the journal | The machine was removed in the app, or enrollment is missing. Enroll it again. |
| "signature check failed" on the machine's page | The document wasn't signed with the admin key the machine pinned. It may have been tampered with: check the server. |
| "unsupported document version" | The agent is older than the app's documents. Upgrade it. |
| A user shows *Failed: … is not allowed by /etc/pm-agent/agent.conf* | Allow the group or shell in `agent.conf` on that machine, or pick another. |
| `~/.ssh/authorized_keys has damaged pm-agent markers` | Someone edited the `# BEGIN pm-agent` / `# END pm-agent` lines. Fix or delete them by hand, then re-apply. |
| Machine shows *Offline* | No check-in for 2 minutes. Check network access to the app URL and `journalctl -u pm-agent`. |

## Acceptance checklist

Before relying on a new version, on one real Ubuntu machine:

1. Install or upgrade the package. `pm-agent --version` shows the new version, and the machine shows *Online* in the app.
2. Create a user with `sudo` and an SSH key. Log in with the generated password (change it when asked), and with the key; `sudo -v` works.
3. Rotate the password: the old one stops working and the new one works.
4. Lock the user: both password and key logins are refused. Unlock: both work again.
5. On the machine, run `sudo usermod --shell /bin/sh <user>`. Within a minute the user shows *Changed on machine*. **Review → Re-apply** puts `/bin/bash` back.
6. Create a user by hand (`sudo useradd -m bob`), **Adopt** them in the app, and check they are now listed as managed.
7. Delete both users (home directories kept unless you choose otherwise). Check **Activity** lists every step.
