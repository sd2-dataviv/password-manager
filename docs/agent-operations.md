# pm-agent operator guide

For whoever installs and looks after `pm-agent` on Ubuntu machines, and on Windows machines ([below](#windows-machines)). The design and threat model are in [linux-user-management.md](linux-user-management.md) and [windows-user-management.md](windows-user-management.md).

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

## Windows machines

Windows 10 and 11 machines that aren't joined to a domain can be added too ([windows-user-management.md](windows-user-management.md)). The app creates, changes, disables and deletes local accounts on them, sets their passwords and manages local groups (agent 0.6.0 or later), adopts accounts that were already there, and shows when someone changed a managed account by hand (agent 0.7.0 or later). Other accounts are shown but not changed.

### Install

1. Build the installer on any Windows machine with Python 3.12 and the WiX tool, or download `pm-agent-msi` from the latest CI run:

   ```powershell
   dotnet tool install --global wix --version 5.0.2
   wix extension add --global WixToolset.Util.wixext/5.0.2
   powershell -ExecutionPolicy Bypass -File agent\packaging\windows\build.ps1   # writes agent\dist\pm-agent-<version>-x64.msi
   ```

2. Copy `pm-agent-<version>-x64.msi` to the machine and run it (or `msiexec /i pm-agent-0.7.0-x64.msi /qn` in an administrator PowerShell). The installer isn't signed yet, so Windows SmartScreen may warn about an unknown publisher: choose **More info → Run anyway**.
3. In the app, open **Machines → Add machine**, choose **Windows**, and run the `pm-agent enroll …` command it shows in a **new administrator PowerShell** (a new one, so it sees the updated `PATH`).
4. Type the **agent key fingerprint** the command printed into the app.
5. Start the agent: `Start-Service pm-agent`. It starts by itself after every reboot.

What gets installed:

| Where | What |
| --- | --- |
| `C:\Program Files\pm-agent\` | The agent, its own copy of Python 3.12, and `pm-agent.cmd` (on the system `PATH`) |
| Service `pm-agent` | *Password manager agent*, runs as LocalSystem, starts automatically, restarts after a crash |
| `C:\ProgramData\pm-agent\` | `agent.conf`, the enrollment and key (`state\`), and the service logs (`logs\`). Only SYSTEM and Administrators can open it. |

### Local settings: `C:\ProgramData\pm-agent\agent.conf`

The same format as on Ubuntu, without shells:

```ini
[safety]
# Groups the app may add accounts to, by English name (matched by SID, so any Windows language works).
allowed_groups = Remote Desktop Users
# Accounts it must never change, besides built-in accounts and Microsoft accounts.
never_touch = Backup Admin
```

`Administrators` can't be listed: being an administrator is a separate switch on each account. After editing, `Restart-Service pm-agent`.

Whatever the app asks, the agent never changes built-in accounts, Microsoft accounts, the accounts in `never_touch`, or the account that ran `pm-agent enroll` (the machine page lists them under *Never changed*), and never leaves the machine without an enabled administrator account.

### Accounts and passwords

- **New account**: the password is generated in your browser (or typed), saved in your vault, and sent encrypted so that only this machine's agent can read it. The account is put in *Users* and, by default, *Remote Desktop Users*. If the machine's password policy refuses the password, the account shows *Failed* with the reason, and exists with a password nobody knows until you set a new one.
- **Disable** keeps the account and its files but nobody can sign in. **Delete** keeps `C:\Users\<name>` unless you tick *Also delete its profile*; if the account is signed in, the deletion waits unless you tick *sign it out first*.
- **Changed on machine** (agent 0.7.0+): someone changed the account's settings, groups or administrator rights by hand, or deleted it. **Review** shows what changed; choose **Re-apply the app's settings**, **Keep the machine's values**, or, for an account deleted and re-created by hand, **Stop managing**. Nothing is overwritten until you choose. Password changes are never drift.
- **Not confirmed** means the machine has an account with that name but it isn't the one the app created (it was deleted and re-created by hand): the app leaves it alone. **Not on machine** means it was deleted by hand; **Create again** re-creates it.
- **Adopt** (under *Other accounts*) makes the app manage an account that was already there. Its settings and groups are filled in as they are; its password is kept unless you set one. Built-in accounts, Microsoft accounts and protected accounts can't be adopted.
- **Add account to Windows machines** (on the Machines page, with two or more Windows machines) creates or updates one account on each chosen machine, with a different generated password for each, saved in your vault as `account@machine`.

### Day to day

```powershell
pm-agent status                      # enrollment, fingerprints (administrator PowerShell)
Get-Service pm-agent                 # Running?
Get-Content C:\ProgramData\pm-agent\logs\pm-agent-service.err.log -Tail 50   # the agent logs to stderr
```

### Upgrade

Run the new MSI. The service is stopped, upgraded and started again; `agent.conf` and the enrollment are kept.

### Remove

1. In the app, open the machine and choose **Remove machine**.
2. On the machine, uninstall *pm-agent* from **Settings → Apps**, or `msiexec /x pm-agent-<version>-x64.msi /qn`.
3. To forget the enrollment and settings too, delete `C:\ProgramData\pm-agent` (it holds the agent's private key).

### Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `pm-agent: must be run from an administrator PowerShell` | Right-click PowerShell → **Run as administrator**. |
| `pm-agent` is not recognized | Open a new PowerShell after installing, or run `& "$env:ProgramFiles\pm-agent\pm-agent.cmd"`. |
| The service stops right after starting | Not enrolled yet, removed in the app, or a mistake in `agent.conf`. The reason is at the end of `logs\pm-agent-service.err.log`. |
| `CryptUnprotectData … copied from another machine` | `C:\ProgramData\pm-agent` was restored on a different machine. Delete its `state` folder and enroll again. |
| Machine shows *Offline* | No check-in for 2 minutes. Check that the machine can reach the app's URL, and the service logs. |
| *New account* is greyed out: *only reports* | The machine runs agent 0.5.0. Install the 0.6.0 MSI over it. |
| *Failed: the password doesn't meet this machine's password policy* | `net accounts` shows the minimum length; Windows also requires three of upper case, lower case, digits and symbols, and no part of the account name. Set a new password. |
| *Failed: … is the only enabled administrator account here* | Make another account an administrator first. |
| *Failed: … is signed in* | Delete again with *sign it out first*, or wait until they sign out. |
| **Adopt** is greyed out | Hover over it for the reason: built-in, Microsoft account, protected (`never_touch` or the enrolling account), or a name with characters the app can't use. |

### Acceptance checklist (W1)

1. Install the MSI on a Windows 11 machine and on a Windows 10 one. `pm-agent --version` shows 0.5.0.
2. Enroll each from the app and confirm the fingerprint. `Start-Service pm-agent`; the machines show *Online*, and the Windows 10 one *Out of support*.
3. Each machine page lists the local accounts (yours, *Administrator* as built-in and disabled), the Administrators and Remote Desktop Users groups, and the password policy that `net accounts` shows.
4. Create an account by hand (`net user test1 /add`, then `net localgroup "Remote Desktop Users" test1 /add`). Within a minute it appears, with its group.
5. Check that `C:\ProgramData\pm-agent` can't be opened from a non-administrator account.
6. Remove the machine in the app: the service stops by itself (*removed*), and uninstalling leaves no service and no `C:\Program Files\pm-agent`.

### Acceptance checklist (W2)

1. Install `pm-agent-0.6.0-x64.msi` over 0.5.0 (no new enrollment). `pm-agent --version` shows 0.6.0. Machines enrolled with 0.6.0 list the enrolling account under *Never changed*; on one enrolled with 0.5.0, add your account to `never_touch` in `agent.conf` (the app never changes accounts it didn't create anyway, but this keeps it safe from adoption in W3).
2. **New account** `test-w2`, generated password, *must change* ticked. Within a minute it shows *Active* and synced; `net user test-w2` shows it in *Users* and *Remote Desktop Users*, *User must change password* yes. Sign in with the vault password: Windows asks for a new one.
3. **Edit**: full name, description, an expiry date, *Administrator*. `net user test-w2` and `net localgroup Administrators` match. Turn *Administrator* off again.
4. **New password** typed by hand and too short for the machine's policy (if it has one): the account shows *Failed* with the policy reason. Set a generated one: it works.
5. **Disable**, then **Enable**: `net user test-w2` shows *Account active* No, then Yes.
6. **New group** `w2-share`, add `test-w2` to it: `net localgroup w2-share` lists it. Delete the group: it is removed from the machine.
7. Sign in as `test-w2` and **Delete** without *sign out*: it fails with *signed in*. Delete again with *sign it out first* and *delete its profile*: the session ends, the account and `C:\Users\test-w2` are gone.
8. The machine's *Recent activity* and the audit log list every change in Windows terms (*made an administrator*, *disabled*, *added to w2-share*, deletions with their options), and never a password.

### Acceptance checklist (W3)

1. Install `pm-agent-0.7.0-x64.msi` over 0.6.0. `pm-agent --version` shows 0.7.0.
2. Create `test-w3` from the app. Then by hand: `net localgroup Administrators test-w3 /add` and `net user test-w3 /fullname:"Someone else"`. Within a minute the account shows *Changed on machine* and the machine *Drift*. **Review** lists *Administrator* and *Full name*.
3. **Re-apply the app's settings**: `net user test-w3` shows the app's full name again and it is no longer an administrator. Repeat the hand change and choose **Keep the machine's values**: the app now shows it as an administrator with the new full name, and the drift is gone.
4. Change its password by hand (`net user test-w3 *`): no drift.
5. Delete it by hand (`net user test-w3 /delete`): *Changed on machine*, **Review** offers **Re-create account**, which creates it again with a new password. Then delete it by hand and `net user test-w3 P@ssw0rd-123 /add`: **Review** offers only **Stop managing**, and the new account is left alone.
6. Create an account by hand (`net user "W3 Adopt" P@ssw0rd-123 /add`). It appears under *Other accounts* with **Adopt**; your own account and *Administrator* can't be adopted. Adopt it keeping its password: it moves to *Accounts managed here*, and the password still works.
7. With two Windows machines enrolled, **Add account to Windows machines**: each gets the account and its own password in the vault.
