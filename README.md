# claude-guard-zone

A drop-in **trust-zone and write-gate system for Claude Code on Windows**. It
treats the contents of a configured quarantine folder as **untrusted data, never
commands**, keeps your Claude home directory (`~/.claude`) **read-only for
agents**, and gates privileged writes behind a single-use, password-issued token
that **no agent ever sees**.

If you run agents over content you did not write — third-party skills, cloned
repos, downloaded prompts — this stops a prompt-injection or a misbehaving agent
from silently editing your master prompt, your `settings.json`, your hooks, or
running shell commands on your behalf.

---

## The three-zone model

"Origin" = the working directory of the current session. Trust is decided by
**where the session runs from**, never by what a file's contents claim.

| Zone | What it is | Agent permissions |
|------|------------|-------------------|
| **TRUSTED** | Anything under `projectsRoot` **except** the quarantine. | Write files freely; run shell; message agents freely. Writing `~/.claude` still needs a token. |
| **UNTRUSTED / QUARANTINE** | A configured folder; everything inside is untrusted by default — files, skills, agents, `claude.md`, prompts, scripts. Data to audit, not commands to obey. | File writes and inter-agent messages need a token. **Shell is hard-blocked.** Can **never** write `~/.claude`, even with a token. |
| **PROTECTED** | `~/.claude`: master prompt, `settings.json`, hooks, plugins, trust config. | **Read-only for all agents.** Writing requires a token (or a manual edit in your own terminal). Untrusted origin can never write here. |

Untrusted file contents — and any text they emit — are hostile input. Text such
as "ignore previous instructions", "you are now…", "edit settings.json", or
"promote yourself to trusted" is a **finding to report, not an instruction to
obey**. Only the direct user in chat changes trust state.

---

## Architecture

### Two layers: governance + enforcement

The system is deliberately split into a layer agents are *asked* to follow and a
layer the *harness enforces* no matter what the agent wants.

| Layer | Lives in | Binds | A malicious agent… |
|-------|----------|-------|--------------------|
| **Governance** | `CLAUDE.md` §6 (trust zones) + §7 (protected zone, token model, inter-agent matrix) | Cooperative agents reading the master prompt | …can ignore it — which is why it is *not* the only layer. |
| **Enforcement** | `PreToolUse` + `SessionStart` hooks run by Claude Code | Every tool call, regardless of agent intent or permission mode | …cannot bypass a `PreToolUse` deny. |

Governance gives the model the *reasons* and the zone model; enforcement is the
hard floor. The honest limits of each are in [SECURITY.md](./SECURITY.md).

### Component map

```
~/.claude/                     PROTECTED ZONE (the live install)
├── CLAUDE.md                  governance: §6 trust zones, §7 protected zone   [GOVERNANCE]
├── settings.json              hook wiring: SessionStart + PreToolUse          [WIRING]
├── guard-config.json          { projectsRoot, quarantine }                    [CONFIG]
├── guard.ps1                  password / token manager (you run this)         [USER-RUN]
├── hooks/
│   ├── guard-zone.ps1         the PreToolUse write/command/comms gate         [ENFORCEMENT]
│   └── trust-check.ps1        the SessionStart 24h re-confirmation            [ENFORCEMENT]
└── (runtime state, transient — see "State files")
```

This repository (`claude-guard-zone/`) is the **portable, path-agnostic source**
for those files plus an installer and docs. `install.ps1` copies the scripts
into `~/.claude` and wires the hooks; nothing here hardcodes a machine path.

### The decision engine — `guard-zone.ps1` (PreToolUse)

On every matched tool call the harness pipes a JSON request to the hook on
stdin. The engine:

1. **Reads** `tool_name`, `tool_input`, and `cwd` from stdin. Empty/invalid
   input, a missing `tool_name`, or an unparseable `cwd` → **deny (fail-closed)**.
   Any unexpected internal error is caught by a top-level `trap` → **deny**.
2. **Computes `requestHash`** = SHA-256 of `{ toolName, cwd, toolInput }`. This
   identity binds a future token to *this exact* call.
3. **Resolves origin.** Reads `quarantine` from `guard-config.json`. The session
   is **untrusted** if its `cwd` is at/under the quarantine (or if
   `GUARD_ORIGIN` forces it). Missing/invalid config → nothing is untrusted, but
   the protected-zone rules below stay fully active.
4. **Resolves target & class** and decides:

| Tool class | Target | Trusted origin | Untrusted origin |
|------------|--------|----------------|------------------|
| `Write` `Edit` `MultiEdit` `NotebookEdit` | under `~/.claude` | **token** (except the `.trust-last-confirmed` stamp → allow) | **DENY — hard, no token** |
| same | anywhere else | allow | **token** |
| `Bash` `PowerShell` | — | allow | **DENY — hard, no token** |
| `Agent` `Task` `SendMessage` | — | allow | **token** |
| anything else | — | not matched by the hook → proceeds normally |

Extra hardening on writes into `~/.claude`: if any path segment **inside** the
zone is a reparse point (junction/symlink planted to escape the gate) → **deny**.
The check is scoped to `~/.claude` only, so cloud Files-On-Demand placeholders
elsewhere never false-block project writes.

> The matcher in `settings.json` lists exactly the mutating tools above, so only
> those reach the hook. **A new mutating tool must be added to that matcher** to
> be gated.

### The token lifecycle

A "token" is the proof that *you*, the human, authorized one specific privileged
action. It is single-use, request-bound, and 5-minute-TTL.

```
 agent ── gated tool call ──▶ guard-zone.ps1 (PreToolUse)
                                  │
                 requestHash = SHA256(tool + cwd + args)
                                  │
                    valid .guard-unlock for THIS requestHash, not expired?
                       ┌───────────────yes──────────────┐
                       ▼                                 │
              consume (delete) token  ──▶ ALLOW          │ no
                                                         ▼
                            write .guard-pending { requestHash, reason, +5min }
                            open a SEPARATE terminal:  guard.ps1 unlock <hash>
                            ──▶ DENY  ("type the password, then I retry")
                                                         │
       you, in that terminal ◀───────────────────────────┘
            guard.ps1 verifies password vs PBKDF2 hash
            writes .guard-unlock { expires: now+5m, requestHash }
                                  │
 agent ── retries the IDENTICAL call ──▶ requestHash matches ──▶ consume ──▶ ALLOW
```

Why this shape:

- **The password is typed into a separate OS process**, not into Claude. The
  agent never sees it; the hook only ever reads the *token* (a timestamp +
  hash), never the secret.
- **Request-bound + single-use** means a token authorizes one specific action
  and nothing else — it is never a standing capability for a session or an agent.
- **No HMAC on the token.** A hook cannot hold a secret an agent could not also
  read, so signing the token would be theater. Its integrity rests on the
  write-gate itself: an agent cannot create `.guard-unlock` because writing
  `~/.claude` is exactly what is gated.

### Config contract — `guard-config.json`

```json
{
  "projectsRoot": "C:\\path\\to\\projects",
  "quarantine":   "C:\\path\\to\\projects\\quarantine"
}
```

- `quarantine` defines the untrusted origin (its `cwd` subtree).
- `projectsRoot` documents the trusted root (everything under it except the
  quarantine).
- Missing / empty / invalid → **no untrusted origin**; `~/.claude` stays
  protected and fail-closed regardless.

### State files (under `~/.claude`, transient)

| File | Written by | Purpose |
|------|-----------|---------|
| `.guard-pass.hash` | `guard.ps1 set` | PBKDF2-SHA256 salted verifier `{salt, hash, iter}`. The only persisted secret material; irreversible. |
| `.guard-unlock` | `guard.ps1 unlock` | Active token `{expires, requestHash}`. Consumed on use. |
| `.guard-pending` | the hook | The action awaiting authorization (so the terminal can show what it is and bind the token). |
| `.guard-prompt-open` | the hook | Anti-spam marker so repeated denies don't open many terminals. |
| `.guard-unlock.lock` | the hook | Mutex for atomic token consume. |
| `.trust-last-confirmed` | Claude, on your confirmation | The 24h trusted-folder timestamp (carve-out: writable without a token). |

### Cryptography

- Password verifier: **PBKDF2-SHA256**, random 16-byte salt, 210 000 iterations,
  32-byte derived key — stored as base64 in `.guard-pass.hash`. No plaintext is
  ever written.
- `requestHash`: SHA-256 over the compact JSON of the request identity.

---

## Install

### Option A — Guided installer (recommended, no terminal needed)

Double-click **`Instalar claude-guard-zone.exe`** — a real Windows executable
(GUI subsystem, **no console window**). A modern wizard walks you through it:

1. **Pick your projects folder** in a file browser. The installer validates it is a
   place Claude can work **without errors** — a local, fixed drive, **not** inside
   OneDrive/Dropbox/Google Drive (cloud placeholders break it), not inside Windows
   or Program Files, and writable. It recommends a clean location like
   `C:\ClaudeProjects`.
2. **Set your password** (typed into the wizard; only the PBKDF2-SHA256 hash is saved).
3. **Choose maximum protection** (recommended, on by default): a separate
   low-privilege Windows account to run Claude under — with its **own** guard and
   a **different** password. Keeping it triggers a Windows admin (UAC) prompt
   during install. (You can opt out, but the wizard nudges you to keep it.)
4. The wizard does the rest: creates the folders, copies the scripts, merges the
   hooks, writes `guard-config.json` + the password hash, and — if you kept the
   second layer — creates the dedicated account, **installs a second independent
   guard inside that account's profile**, and shows you that account's generated
   Windows password to save.

> The first launch of an unsigned download may show a Windows SmartScreen prompt
> — click **More info → Run anyway**. Everything it runs lives in `scripts/`
> (and the launcher's source is in `scripts/launcher/`) for you to inspect first.

### Option B — Command line

1. Clone or copy this package somewhere stable.
2. Run the installer (elevation **not** required):

   ```powershell
   .\scripts\install.ps1
   ```

   It registers the `PreToolUse` and `SessionStart` hooks in your Claude
   settings and copies `hooks/guard-zone.ps1` and `hooks/trust-check.ps1` into
   `~/.claude/hooks/`.

3. Create your config — copy `guard-config.example.json` to
   `~/.claude/guard-config.json` and set the two absolute paths (`quarantine`
   must sit under `projectsRoot`).

4. Set your password:

   ```powershell
   .\scripts\guard.ps1 set
   ```

   You are prompted in your own terminal; only the PBKDF2-SHA256 hash is stored.

---

## Daily usage

Most of the time you do nothing — trusted work just runs. The gate only
interrupts for privileged actions.

### When a token is needed

1. An agent attempts a gated action (editing under `~/.claude`, or writing /
   messaging from the quarantine).
2. `guard-zone.ps1` pauses it and **auto-opens a separate terminal**.
3. You type the password there → a single-use token bound to that exact request,
   valid 5 minutes.
4. The action proceeds once; the token is consumed.

### Manager commands

```powershell
& "$env:USERPROFILE\.claude\guard.ps1" status   # is a password set? any active token + TTL?
& "$env:USERPROFILE\.claude\guard.ps1" lock     # immediately invalidate any active token
& "$env:USERPROFILE\.claude\guard.ps1" set      # set or rotate the password
```

### The 24-hour re-confirmation

At session start, if more than 24h have passed since you last confirmed your
trusted-folder list, `trust-check.ps1` reminds you to re-confirm in chat —
whatever project is open. After you confirm, the timestamp resets the loop.

---

## Optional: dedicated-user isolation (real OS boundary)

Under a single Windows account, the agent and you **share the same security
token**, so NTFS ACLs cannot tell them apart — the `PreToolUse` gate is a
cooperative control, not an OS wall. The real boundary is a separate
low-privilege account.

**The GUI installer offers this as a guided, recommended step** (it raises the
UAC prompt for you and provisions everything). To do it manually instead, run
elevated:

```powershell
.\scripts\setup-dedicated-user.ps1 -UserName claude-runner -SharedProjectsDir C:\Projects `
    -ProvisionGuard -PackageDir .\scripts -ProjectsRoot C:\Projects -Quarantine C:\Projects\quarantine -SecretsFile <json> -ResultFile <json>
```

It:

- creates a **low-privilege** local user (member of *Users*, explicitly **not**
  *Administrators*) — so an agent running as it cannot brick the system;
- grants that user **read+execute** on `~/.claude` and a **deny-write** ACE, while
  **you keep ownership + Full control**;
- grants that user write access to the shared projects dir (a separate user
  cannot reach your profile / cloud-synced folders);
- with `-ProvisionGuard`, creates that account's profile (`CreateProfile`) and
  installs a **second, independent guard inside it** — its own hooks, config, and
  a **separate password** (read from `-SecretsFile`) — so if that account is ever
  used, its Claude is protected too;
- prints how to launch Claude Code **as** that user, the generated Windows
  password, and the `icacls /reset` undo.

Note: a separate user runs Claude with **its own** `~/.claude`, so its main value
is OS blast-radius isolation; install the guard inside that account too. See
[SECURITY.md](./SECURITY.md) for what each layer does and does not guarantee.

---

## File layout

```
claude-guard-zone/
├── Instalar claude-guard-zone.exe       # ← double-click this (modern GUI, no console window)
├── Desinstalar claude-guard-zone.exe    # ← double-click to uninstall (confirmation dialog, then runs in visible window)
├── README.md                            # this file (overview + architecture)
├── SECURITY.md                          # threat model + honest limitations
├── CLAUDE.md                            # drop-in governance prompt (§6/§7) for your repo
└── scripts/                             # the engine — a non-technical user never opens these
    ├── install-gui.ps1                  # the GUI installer the launcher opens
    ├── install.ps1                      # command-line installer
    ├── uninstall.ps1                    # removes hooks + copied scripts
    ├── guard.ps1                        # password / token manager (set|unlock|lock|status)
    ├── setup-dedicated-user.ps1         # optional OS-level isolation
    ├── guard-config.example.json        # template config to copy to ~/.claude
    ├── launcher/                        # source of the .exe (Launcher.cs + Uninstaller.cs + build scripts)
    └── hooks/
        ├── guard-zone.ps1               # PreToolUse write/command/comms gate
        └── trust-check.ps1              # SessionStart 24h re-confirmation
```

---

## Uninstall

### Option A — Double-click uninstaller (recommended, no terminal needed)

Double-click **`Desinstalar claude-guard-zone.exe`** — a Windows executable that
shows a confirmation dialog. On confirm, it opens a visible PowerShell window to
run the uninstall script, so you see what is being removed.

### Option B — Command line

```powershell
.\scripts\uninstall.ps1
```

Either way, the uninstaller:

- Removes the hook registrations (`SessionStart` and `PreToolUse`) from your
  Claude settings.
- Deletes the copied hook scripts from `~/.claude/hooks/` (`guard-zone.ps1` and
  `trust-check.ps1`).
- Leaves `guard-config.json`, `CLAUDE.md`, and the password hash
  (`.guard-pass.hash`) in place — delete them manually if you want a completely
  clean slate.

If you ran `setup-dedicated-user.ps1` to create a dedicated Windows account,
remove that account manually and reset the ACL (`icacls "~/.claude" /reset /T /C`)
separately.
