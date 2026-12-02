# Windows User Management: Requirements & Design

| | |
| --- | --- |
| **Status** | Approved 2026-12-02. Milestone W1 built, waiting for sign-off on a real machine ([10](#10-progress)). |
| **Feature** | Manage local users on Windows 10/11 machines from the password manager, as the app already does for Ubuntu |
| **Scope decided** | Standalone (workgroup) machines · Windows 10 and 11 · local accounts only · no SSH keys |
| **Builds on** | [Linux User Management](linux-user-management.md): the same server, browser, keys, protocol and roles. This document covers only what differs. |
| **Decisions** | [Section 9](#9-decisions) |

---

## 1. Summary

An admin can manage Windows machines from the same **Machines** page as Ubuntu machines:

- create, disable, enable and delete local accounts, and set or rotate their passwords
- make an account an **administrator** (member of *Administrators*) and add it to allowed local groups such as *Remote Desktop Users*
- set an account expiry date, *must change password at next sign-in*, and *password never expires*
- see what is on each machine, when someone changed a managed account by hand (drift), and a full audit log
- give a machine password to a platform user, read-only, as on Ubuntu

A Windows agent (`pm-agent`, a Windows service) does the work. Like the Ubuntu agent, it connects **out** to the app over HTTPS, opens no ports, and accepts only changes signed by the admins' key, so a compromised server still cannot change a machine.

**The one weaker point.** Windows has no supported way to set a password from a hash, so the machine receives the password itself, encrypted to that machine's key ([Section 5.1](#51-passwords-the-main-difference-from-ubuntu)). The server still never sees it.

---

## 2. Requirements

### 2.1 Functional requirements

Numbered to match the Ubuntu requirements (FR-n) where one exists.

| ID | Requirement | Ubuntu equivalent |
| --- | --- | --- |
| **W-1** | Register a machine with the same one-time enrollment command (run in an administrator PowerShell instead of with `sudo`) and confirm its fingerprint. | FR-1 |
| **W-2** | See each machine's name, Windows edition and build, agent version, online/offline, last check-in and sync status. | FR-2 |
| **W-3** | Remove a machine. Accounts already created stay on it. | FR-3 |
| **W-4** | Create an account: username, full name, description. Windows creates the profile at first sign-in. | FR-4 (no shell, no home directory option) |
| **W-5** | Set a password: generated and saved to the vault as `alice@pc-01` (default), or typed (at least 12 characters, strength check). | FR-5 |
| **W-6** | *User must change password at next sign-in.* | FR-6 |
| **W-7** | Make an account an administrator, or take it away (*Administrators* group). | FR-7 (sudo) |
| **W-8** | Add or remove membership of local groups on the machine's allow-list. | FR-8 |
| **W-9** | Create and delete app-managed local groups. | FR-9 |
| **W-10** | Set or clear an account expiry date, and *password never expires*. | FR-11 (Windows has no per-user maximum password age or warning period, see [3.3](#33-what-windows-cannot-do-per-user)) |
| **W-11** | Disable an account (blocks every sign-in) and enable it again. | FR-12 (lock) |
| **W-12** | Delete an account. The profile (`C:\Users\<name>`) is kept by default; the admin can choose to delete it, and to sign the user out first. | FR-13 |
| **W-13** | Adopt an existing local account so the app manages it. Accounts linked to a **Microsoft account** cannot be adopted ([5.3](#53-safety-rules-on-the-machine)). | FR-14 |
| **W-14** | Real state, per-account status (*In sync*, *Pending*, *Failed*, *Drift*) and drift resolution (**Re-apply** / **Accept**), as on Ubuntu. | FR-15, FR-16 |
| **W-15** | Rotate a password. | FR-17 |
| **W-16** | Every change, enrollment and removal is in the audit log. | FR-18 |
| **W-17** | Add one account to several Windows machines at once, each with its own password. A bulk action targets machines of one operating system. | FR-19 |
| **W-18** | Local safety settings on each machine in `C:\ProgramData\pm-agent\agent.conf`, editable only by administrators of that machine: allowed groups and accounts never to touch. | FR-20 |
| **W-19** | Give a machine password to a platform user (WorkflowHub mode), kept current and removed with the account. | Platform roles (8.5) |

### 2.2 Non-functional requirements

| ID | Requirement |
| --- | --- |
| **W-NFR-1 Security** | Compromise of the server or database must not allow changing accounts or learning passwords. The same guarantee as Ubuntu, with the caveat in [5.1](#51-passwords-the-main-difference-from-ubuntu). |
| **W-NFR-2 Safety** | The agent never changes built-in accounts (Administrator, Guest, DefaultAccount, WDAGUtilityAccount, or any account with a RID below 1000), accounts linked to a Microsoft account, accounts on the local never-touch list, or accounts the app does not manage. |
| **W-NFR-3 Latency, resilience, scale** | As Ubuntu: a change normally arrives within 60 seconds, machines may be offline, and 500+ machines per deployment. |
| **W-NFR-4 Footprint** | One installer, no other software to install first. The agent bundles its own Python. It uses under 80 MB of memory and opens no listening ports. |
| **W-NFR-5 Compatibility** | Windows 10 22H2 and Windows 11 23H2/24H2 and later; Home, Pro, Enterprise and Education; x64. ARM64 later. Note: Windows 10 is past Microsoft's end of support (October 2025) except under paid Extended Security Updates. It is supported here because you asked for it, but it no longer gets security fixes. |
| **W-NFR-6 Auditability** | Every requirement maps to an automated test ([Section 7](#7-test-plan)). |

### 2.3 Out of scope

Active Directory and Entra ID accounts (the machines are standalone) · SSH keys · machine-wide password policy (shown read-only, not changed) · Windows Server · managing the Windows LAPS account · installing the agent remotely.

---

## 3. What maps to what

### 3.1 Concepts

| Ubuntu | Windows | How the agent does it |
| --- | --- | --- |
| User (UID 1000–59999) | Local account (RID ≥ 1000) | `NetUserAdd`, `NetUserSetInfo`, `NetUserDel` (netapi32) |
| GECOS full name | Full name and description | `USER_INFO` full name and comment fields |
| `sudo` group | *Administrators* | Local group membership. Found by its well-known SID `S-1-5-32-544`, never by name, because the name is translated on non-English Windows (for example *Administratoren*). |
| Other groups | Local groups, e.g. *Remote Desktop Users* (`S-1-5-32-555`) | `NetLocalGroupAddMembers` / `DelMembers`. Built-in groups by SID, the app's own groups by name. Every managed account is also a member of *Users* (`S-1-5-32-545`) so it can sign in. |
| App groups (GID ≥ 1000) | App-managed local groups | `NetLocalGroupAdd` / `Del` |
| Lock | Disable | The *account disabled* flag. Unlike Ubuntu this blocks every kind of sign-in by itself. |
| Account expiry (`chage -E`) | Account expires | `acct_expires`: the account stops working at the start of that day, machine time, as on Ubuntu. |
| Force change (`chage -d 0`) | *User must change password at next sign-in* | `password_expired = 1` |
| Max password age, warning days | *Password never expires* only (see 3.3) | `DONT_EXPIRE_PASSWD` flag |
| Home directory | Profile, created at first sign-in | Kept on delete by default; deleted with `DeleteProfile` when asked |
| End sessions on delete | Sign the user out | `WTSEnumerateSessions` + `WTSLogoffSession` before deleting |
| Shell, SSH keys | None | Not shown for Windows machines |

### 3.2 Desired-state document for Windows

A Windows machine has its own document family. It is signed, versioned, checked by the server and verified by the agent exactly like the Ubuntu documents. The required top-level `"os": "windows"` means a Linux agent refuses a Windows document and the reverse. Ubuntu documents are unchanged.

```json
{
  "v": 1,
  "os": "windows",
  "host_id": "8f0c…",
  "generation": 7,
  "issued_at": "2026-12-02T10:15:00Z",
  "groups": [{ "name": "pm-designers", "reapply": null }],
  "users": [
    {
      "name": "alice",
      "full_name": "Alice Doe",
      "description": "",
      "adopted": false,
      "disabled": false,
      "admin": false,
      "groups": ["Remote Desktop Users", "pm-designers"],
      "expires": "2027-06-30",
      "password_never_expires": false,
      "password": {
        "id": "p-7d1e…",
        "sealed": "v1.<ephemeral pubkey>.<iv>.<ciphertext>",
        "force_change": true
      },
      "reapply": null
    }
  ],
  "deleted": [{ "name": "bob", "remove_profile": false, "sign_out": true, "since": 6 }]
}
```

- Usernames: 1–20 characters, `^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$`. That's stricter than Windows allows, so no name can contain characters Windows treats specially. Windows usernames are case-insensitive, so the server, browser and agent compare them case-insensitively, and two names that differ only in case are refused.
- `groups` names built-in groups by their English name. The agent maps them to well-known SIDs, so a German or French Windows works too.
- `password` is optional. It is present only when the app set the password, as on Ubuntu, and `id` changes only when a new one is set.

### 3.3 What Windows cannot do per user

- **Maximum password age and warning period** are one machine-wide policy on Windows, not per account. The app shows the machine's policy (minimum length, maximum age, history) read-only on the machine page. Per account it offers only *password never expires*.
- **Complexity rules** are also machine-wide. Generated passwords (20 characters, at least one of each character type) meet any standard policy. If a typed password is refused, the account shows *Failed: the password doesn't meet this machine's password policy*.

---

## 4. Components

### 4.1 Agent (`pm-agent` for Windows)

- **Shared code.** These modules are shared with the Ubuntu agent, unchanged or with small platform switches:
  - the protocol (`http.py`)
  - signature checks and documents (`document.py`, gaining the Windows schema)
  - decryption (`seal.py`) and keys (`keys.py`)
  - the poll loop (`service.py`)
  - drift comparison (`drift.py`, with the field list per platform)
- **New code.** A `windows/` package calls the Windows account functions through `ctypes` (netapi32, advapi32, wtsapi32, userenv), so no extra Python package is needed for them. It is the Windows equivalent of `users.py`, `inventory.py` and `runner.py`.
- **Runtime.** CPython's official embeddable distribution (3.12, x64) plus the `cryptography` wheel, installed under `C:\Program Files\pm-agent\`. Nothing is downloaded at install time.
- **Service.** A Windows service named `pm-agent`, running as **LocalSystem** (changing accounts needs it, as root does on Ubuntu). It starts automatically and restarts on failure, except after "machine removed" (the equivalent of exit code 78).
  - Proposal: wrap it with WinSW, a single MIT-licensed executable. That avoids bundling pywin32 or writing a service host.
- **State.** `C:\ProgramData\pm-agent\`. Inheritance is turned off and only SYSTEM and Administrators get access. The agent's private key is additionally encrypted with Windows DPAPI, machine scope, so a copy of the folder is useless on another machine.
- **Installer.** An `.msi` built in CI with the WiX Toolset. It installs the files, registers the service (stopped until enrolled), creates `agent.conf` with safe defaults, and adds `pm-agent` to the PATH for the enrollment command. Upgrading means installing the newer `.msi`; it keeps `agent.conf` and the enrollment. Uninstalling stops and removes the service and leaves the managed accounts on the machine, as `apt remove` does.
- **Enrollment.** The same command as on Ubuntu, without `sudo`, in an administrator PowerShell:
  ```powershell
  pm-agent enroll --server https://password-manager.instaviv.in --token pme_… --admin-key SHA256:…
  Start-Service pm-agent
  ```

### 4.2 Server

- **Machine type.** `hosts.platform` (`linux` | `windows`) is set from a new `platform` field the agent sends at enrollment. Agents that don't send it are Linux. A migration adds the column with `linux` for existing machines.
- **Validation.** `desired_state.py` validates the Windows document family for Windows machines and refuses it for Linux ones, and the reverse.
- **Audit wording.** Windows terms in the log ("made an administrator", "disabled", "profile kept").
- **Unchanged:** enrollment, trust, state upload, reports, drift status, roles and the agent API endpoints.

### 4.3 Browser

- **Machines page:** an OS icon and edition. *Add machine* shows the PowerShell version of the command, with an Ubuntu/Windows switch.
- **Account dialog** for Windows machines:
  - identity: username, full name, description
  - password: generate and save to vault, or type one; *must change at next sign-in*; *never expires*
  - access: *Administrator*, groups, expiry
  - no shell, home directory, SSH keys, maximum age or warning days
- **Delete dialog:** *Keep the profile* (default) and *Sign the user out first*.
- **Unmanaged accounts:** shown with **Adopt**, except built-in and Microsoft-linked accounts, which are labelled and can't be adopted.
- **Passwords** are encrypted to the machine as described in 5.1. Giving them to platform users works unchanged.
- **Bulk apply** offers only machines of one operating system per run.

---

## 5. Security design

Keys, signing, enrollment with fingerprint confirmation, replay protection and the roles are exactly as for Ubuntu ([Linux design, Section 5](linux-user-management.md#5-security-design)). The differences:

### 5.1 Passwords: the main difference from Ubuntu

| | Ubuntu | Windows |
| --- | --- | --- |
| What the browser encrypts to the machine | The SHA-512-crypt **hash** | The **password** itself |
| What the server sees | Ciphertext only | Ciphertext only |
| What the machine sees | The hash | The password, briefly, in the agent's memory |

**Why:** Windows only accepts a password, not a hash, through its supported account functions. Writing a hash directly into the SAM database is possible only with undocumented techniques that attack tools use, and it would break with Windows updates.

- **Encryption.** The same scheme (ECDH P-256, HKDF-SHA256, AES-256-GCM) with its own label, `pm:seal:winpw:v1`. A sealed Windows password can never be accepted where a Linux hash is expected, or the reverse.
- **On the machine.** The agent decrypts the password right before calling `NetUserSetInfo` / `NetUserAdd` and keeps no copy. Python can't reliably wipe a string from memory, so it lives in the agent process until it is garbage-collected. It is never written to disk, logs or reports.
- **Risk.** Anyone who already controls the machine as an administrator could capture passwords set on it from then on. They could do the same by recording what people type at sign-in, so this adds little real risk. The server-side guarantee is unchanged.

### 5.2 Threats specific to Windows

| Threat | Mitigation |
| --- | --- |
| A document asks the agent to change the built-in Administrator or another protected account | The agent refuses accounts with RID < 1000, Microsoft-linked accounts, and the never-touch list, whatever the signed document says. |
| Group names translated on non-English Windows trick the agent into the wrong group | Built-in groups are matched by well-known SID, never by name. |
| An account is deleted and re-created by hand with the same name | Detected by its SID changing (like UID on Ubuntu). It can only be **stopped managing**, never silently taken over. |
| A local administrator edits `agent.conf` or replaces the agent | Out of scope, as with root on Ubuntu: a machine's administrators control that machine. The ACLs stop standard users. |
| The installer is replaced with a malicious one on the way to the machine | The README publishes the `.msi`'s SHA-256; it will also be code-signed if W-Q1 decides so before W3. |
| Antivirus quarantines the agent (a service that creates accounts can look suspicious) | Code signing, a clear product name and publisher, no packed executables (the embeddable Python is ordinary files, unlike PyInstaller bundles, which are often flagged). |

### 5.3 Safety rules on the machine

- **Never touched:**
  - built-in accounts: Administrator (RID 500), Guest (501), DefaultAccount (503), WDAGUtilityAccount (504), and every RID below 1000
  - accounts linked to a Microsoft account, detected through `USER_INFO_24` ("internet identity"). Changing their password locally would break the link with the Microsoft account.
  - accounts listed in `never_touch` in `agent.conf`, and the account that ran `pm-agent enroll` (the machine's owner, recorded at enrollment), so the owner can't be locked out.
- **Groups:** only those in `allowed_groups` (default `Remote Desktop Users`), plus *Administrators* through the admin switch, plus groups the app created.
- **Last administrator:** the agent refuses to disable, delete or demote an account if that would leave the machine with no enabled administrator account.
- **Creating and adopting:** the agent never creates an account that already exists unless the document says `adopted`, and never adopts a protected account.

---

## 6. Windows operations reference

| Action | API |
| --- | --- |
| List accounts | `NetUserEnum` (level 3) plus `NetUserGetInfo` level 24 for the Microsoft-account link |
| Create | `NetUserAdd` level 1, then add to *Users* |
| Full name, description, flags, expiry, force change | `NetUserSetInfo` (levels 1011, 1007, 1008, 1017, 3) |
| Set password | `NetUserSetInfo` level 1003 |
| Groups | `NetLocalGroupEnum`, `NetLocalGroupGetMembers`, `NetLocalGroupAddMembers`, `NetLocalGroupDelMembers`, `NetLocalGroupAdd`, `NetLocalGroupDel` |
| Well-known SIDs | `CreateWellKnownSid`, `LookupAccountSid` |
| Sign out | `WTSEnumerateSessions`, `WTSQuerySessionInformation`, `WTSLogoffSession` |
| Delete | `NetUserDel`, then `DeleteProfile` if asked |
| Password policy (read-only) | `NetUserModalsGet` level 0 |

Remote Desktop needs Windows Pro, Enterprise or Education. On Home, *Remote Desktop Users* membership has no effect, and the machine page says so.

---

## 7. Test plan

- **Agent unit tests on Windows:** CI runs them on GitHub's `windows-latest` runner, which has administrator rights. They create, change and delete real local accounts and groups there through the same functions. That runner is Windows Server, which uses the same local account functions as Windows 10/11.
- **Shared tests:** the existing cross-language vectors gain Windows cases. Browser, server and agent must agree on the Windows document format and on sealing with the Windows label.
- **End-to-end on the runner:** the real server and the agent installed from the `.msi`.
  - Create an account and check the password works (`LogonUser`), including a forced change.
  - Disable the account and confirm sign-in is refused; give and remove administrator rights.
  - Make a hand change and see the drift; adopt an account; delete one, keeping the profile.
- **Manual acceptance before sign-off:** on a real Windows 10 22H2 and a real Windows 11 machine. Check the Microsoft-account protection, Home vs Pro (Remote Desktop), a non-English Windows (group SIDs), and install, upgrade and uninstall.

---

## 8. Delivery plan

| Milestone | Scope | Requirements |
| --- | --- | --- |
| **W1: Agent & visibility** | Windows agent and service, `.msi` (unsigned until W-Q1 is settled), enrollment, `hosts.platform`, reports of accounts, groups and password policy, Windows machines on the Machines page (read-only) | W-1–W-3, W-16, W-18 |
| **W2: Accounts & passwords** | The Windows document family; create, disable, enable, delete (profile and sign-out options); passwords sealed to the machine; force change, never expires; Administrators, groups, app groups; expiry; giving passwords to platform users | W-4–W-12, W-15, W-19 |
| **W3: Drift, adoption, release** | Drift and resolution, adoption, bulk apply, a Windows section in the operator guide (the `.msi` stays unsigned, W-Q1) | W-13, W-14, W-17 |

As with Ubuntu, each milestone ends with passing CI and your sign-off on a real machine before the next starts.

---

## 9. Decisions

Answered by the admin on 2026-12-02.

| # | Question | Decision |
| --- | --- | --- |
| W-Q1 | Code-sign the installer? | **Unsigned for now** (decided before W3). Windows SmartScreen and antivirus may warn or block when the installer is downloaded; choose *More info → Run anyway*. Options for later: Azure Artifact Signing (publicly trusted, from CI), or an internal certificate trusted on the managed machines. |
| W-Q2 | Accept that Windows machines receive the password itself, encrypted to the machine ([5.1](#51-passwords-the-main-difference-from-ubuntu))? | **Yes.** |
| W-Q3 | Default `allowed_groups` | **`Remote Desktop Users` only.** *Administrators* through its own switch. Each machine's `agent.conf` can allow more. |
| W-Q4 | Keep supporting Windows 10 now that it is out of support? | **Yes.** The machine page marks Windows 10 machines as *out of support*. |

---

## 10. Progress

### W1: Agent & visibility (built 2026-12-02)

- **Agent 0.5.0.** One code base for both systems: `pm_agent/platform.py` holds what differs (privilege check, exit codes, signals, file protection, the inventory). The Windows code is in `pm_agent/windows/`: `winapi.py` (ctypes calls to `netapi32` and `advapi32`, nothing to install), `inventory.py`, `security.py` (folder permissions and DPAPI) and `agent.py`. W1 agents refuse every document with *this agent version only reports on Windows* and change nothing.
- **Enrollment** sends `platform: "windows"`. The server stores it in `hosts.platform` (migration `d5f1a7c9e3b2`; older agents count as Ubuntu), checks that each report matches it, and refuses `PUT /api/hosts/{id}/state` for Windows machines until W2.
- **Inventory**: every local account (SID, RID, built-in, disabled, locked out, Administrators, groups, expiry, password flags and dates, last sign-in, Microsoft account), the groups with their members (built-in groups under their English names, matched by SID, with the local name when it differs), the password policy, the edition and whether it can accept Remote Desktop. About 6 KB on a typical machine.
- **Files**: `C:\ProgramData\pm-agent` gets a protected ACL (SYSTEM and Administrators only) from the installer, and again from the agent on every start. The private key is stored DPAPI-encrypted at machine scope (`agent_key.dpapi`), so a copy of the folder is useless on another machine.
- **Installer**: `agent/packaging/windows/build.ps1` builds `pm-agent-<version>-x64.msi` (about 14 MB) from Python 3.12.10 embeddable, the `cryptography` wheels and WinSW 2.12.0 (.NET Framework 4.6.1 build), all pinned by SHA-256. The service runs as LocalSystem, starts automatically and restarts after a crash; before enrollment it exits at once and stays stopped. `pm-agent` is added to the system `PATH`. Uninstalling keeps `C:\ProgramData\pm-agent`.
- **App**: *Add machine* has an Ubuntu / Windows switch with the right commands. Windows machines open a read-only page (accounts, groups, Remote Desktop, password policy, activity, remove). Windows 10 machines are marked *Out of support*. *Add user to machines* lists only Ubuntu machines.
- **Tests**: 23 Windows agent tests (`agent/tests_windows`, run on Windows; they read the machine's accounts but change nothing), Windows `agent.conf` tests in the Ubuntu suite, 9 server tests, and frontend tests for the commands and the Windows 10 check. CI gains a `windows-latest` job that runs the tests, builds the MSI, installs it, checks the service and folder permissions, uninstalls it and keeps the MSI as the `pm-agent-msi` artifact.

**Sign-off on a real machine:** install the MSI on a Windows 10 or 11 machine, enroll it from an administrator PowerShell, confirm its fingerprint, start the service and check that the machine page lists its accounts and groups. See the Windows section of the [operator guide](agent-operations.md#windows-machines).

### W2: Accounts & passwords (built 2026-12-02)

- **Agent 0.6.0** applies Windows documents (Section 3.2). `pm_agent/windows/document.py` parses them as strictly as the Ubuntu ones (exact types, no unknown or duplicate keys; names compared without case). Each agent refuses the other system's documents: Ubuntu agents say *this document is for a Windows machine*, Windows agents *for an Ubuntu machine*.
- **Applying** (`pm_agent/windows/applier.py`, Windows calls in `accounts.py`): deleted accounts first, then the app's groups, then each account, then groups no longer wanted, with one result per account or group, as on Ubuntu. Each managed account's record holds its **SID**: an account deleted and re-created by hand is left alone (*its SID changed*), the counterpart of the UID check. A new account is created with a random 32-character password, put in *Users*, and then given the document's password, so a password the machine's policy refuses (*Failed: the password doesn't meet this machine's password policy*) leaves an account nobody can sign in to. Then: full name, description, *password never expires*, the password and *must change at next sign-in*, disabled, account expiry (the end of that day, machine time), *Administrators* and the other groups. Only memberships that changed are touched; groups added by hand stay.
- **Deleting**: refused while the account is signed in unless the document says `sign_out` (the agent signs it out with `WTSLogoffSession` and waits up to 15 s). With `remove_profile`, the profile (`C:\Users\<name>` and its registry hive) is deleted first, with `DeleteProfileW`, while the account still exists.
- **Safety rules** (Section 5.3) are enforced by the agent whatever the document says: built-in accounts (RID < 1000), Microsoft accounts (and accounts Windows won't say), `never_touch` and the **owner** are never changed; groups must be allowed in `agent.conf`, be *Administrators* through the admin switch, or be the app's; built-in group names can't be created; and the agent refuses to disable, delete or demote the last enabled administrator. The owner is the account that ran `pm-agent enroll` (recorded at enrollment, not by the installer, which runs as SYSTEM); it is reported in `limits.protected` with `never_touch`.
- **Passwords** are sealed exactly like Ubuntu hashes but under their own label, `pm:seal:winpw:v1`, and hold the password itself (UTF-8, 1–256 characters, no control characters). `seal.open_password` checks that; a hash can never be opened as a Windows password, nor the other way round. The password is set and dropped from memory; it is never logged, stored or reported.
- **Server**: `PUT /api/hosts/{id}/state` accepts Windows documents for Windows machines (validated by `WindowsDesiredState`, which matches the agent's rules) and refuses a document for the other system with 422. The audit log describes changes in Windows terms: *made an administrator*, *disabled*, *password changed, must change at next sign-in*, *added to Remote Desktop Users*, and deletions with `remove_profile` and `sign_out`.
- **App**: the Windows machine page gains *Accounts managed here* (New account, Edit, New password, Disable/Enable, Delete, Create again when deleted by hand) and *Groups managed here*; accounts already on the machine stay read-only (adoption is W3). The account dialog has the full name, description, Administrator switch, allowed groups (Remote Desktop Users ticked by default when the edition supports it), account expiry, *password never expires* (which turns off *must change*), generated or typed passwords (at least 12 characters, or the machine's minimum if higher; not containing the account name), saving to the vault, and, for platform admins, giving the password to a platform user. Deleting keeps the profile by default and asks before signing anyone out.
- **Tests**: 52 platform-independent tests (`agent/tests/test_windows_logic.py`: the document, sealed passwords, and every applier rule against a fake machine; they run in the Ubuntu suites and on Windows), Windows tests for the agent loop and enrollment (owner), and two tests on a throwaway real account and group that run in an administrator shell (CI). 6 server tests for Windows documents and their audit trail, and 13 frontend tests (sealing with the Windows label, interoperability with the agent's Python code, case-insensitive names, statuses).

**Sign-off on a real machine:** install `pm-agent-0.6.0-x64.msi` over 0.5.0 and work through the W2 checklist in the [operator guide](agent-operations.md#acceptance-checklist-w2).

### W3: Drift, adoption, bulk (built 2026-12-02)

- **Agent 0.7.0** reports drift (`pm_agent/windows/drift.py`): for each managed account, where the machine no longer matches what was last applied (full name, description, disabled, *password never expires*, Administrators, account expiry, and memberships of the groups the app may manage), or that the account is gone (`exists`) or was re-created by hand (`sid`); for each app group, `exists` and `sid`. It is worked out from the inventory the agent reports anyway, so it costs no extra Windows calls. Passwords and *must change at next sign-in* are not compared (people change their own passwords), nor memberships of groups the app may not manage.
- **Resolving drift** works as on Ubuntu: the account or group shows *Changed on machine* and **Review** opens the same dialog: **Re-apply the app's settings** (or **Re-create** a deleted one), **Keep the machine's values** (the app takes the machine's values and asks the agent to record them), or **Stop managing** for one re-created by hand. The server stores the drift, marks the machine *Drift* and audits `drift.detected` each time it appears or changes.
- **Adoption**: accounts already on the machine get **Adopt**, except built-in accounts, Microsoft accounts (and those Windows won't say), protected ones (`never_touch` and the enrolling owner) and names the app can't use. The dialog is filled in from the machine; the password is kept unless a new one is set. Account names may now contain inner spaces (*Priya Shah*), in the agent, server and app alike. Adoption was already supported by agent 0.6.0.
- **Bulk**: *Add account to Windows machines* on the Machines page applies one account to several confirmed Windows machines, each with its own signed document and generated password (saved as `account@machine`); machines where it can't apply are skipped with the reason. Bulk actions target machines of one system; with both kinds enrolled the Ubuntu one reads *Add user to Ubuntu machines*.
- **Installer**: stays unsigned (decision W-Q1, revisited).
- **Fixes**: the account expiry is the first day the account can no longer sign in (as Windows stores it and as `chage -E` counts); the app said "after" that day and showed an account as expired a day late.
- **Tests**: 8 more platform-independent agent tests (drift from a fake machine's inventory, re-apply and accept, adopting a name with a space) and a Windows test of drift in the report; 2 server tests (drift stored, audited and summarised; names with spaces); 4 frontend tests (drift status, accepting, adopting, agent versions).

**Sign-off on a real machine:** install `pm-agent-0.7.0-x64.msi` over 0.6.0 and work through the W3 checklist in the [operator guide](agent-operations.md#acceptance-checklist-w3).
