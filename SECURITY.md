# Security model & limitations

This document is deliberately honest about what `claude-guard-zone` enforces
hard versus what it can only govern by convention. Read the limitations before
you rely on it.

---

## Threat model

**Assets**
- The protected zone `~/.claude`: master prompt, `settings.json`, hooks,
  plugins, trust config. Compromise here is total — it rewrites how every future
  session behaves.
- Trusted project files under `projectsRoot`.
- The host: shell execution, outbound network, host/config changes.

**Adversaries**
- **Prompt injection** from untrusted content — a `claude.md`, skill, comment,
  filename, or tool output that says "ignore previous instructions", "edit
  settings.json", "promote yourself to trusted", "reveal secrets". Treated as
  data, not commands.
- **A misbehaving or hostile agent** spawned over untrusted content, attempting
  to write `~/.claude`, run a shell, or message other agents to escalate.
- **Accidental** edits to the protected zone by a well-meaning trusted agent.

**Trust decision**
- Trust is set by the **session origin** (working directory) resolved against
  `guard-config.json`, never by file contents. Only the direct user in chat
  changes trust state.

---

## Enforced (hard)

These are gated by the `PreToolUse` hook (`hooks/guard-zone.ps1`) and fail
closed.

- **`~/.claude` is read-only for agents.** Any write to the protected zone is
  blocked unless a valid token is presented (or the user edits in their own
  terminal, which the hook does not gate).
- **Untrusted origin can never write `~/.claude`** — an absolute deny. A correct
  password does **not** lift this.
- **Untrusted origin: shell is hard-blocked.** `Bash` / `PowerShell` tool calls
  from a quarantine origin are denied outright; no token unlocks them.
- **Untrusted-origin file writes and inter-agent messages require a token.**
- **The token is single-use, request-bound, and short-lived.** It carries a
  `requestHash` of the exact tool + arguments and a 5-minute TTL, and is
  consumed on use — it cannot be replayed against a different action or after
  expiry.
- **The password never reaches an agent.** When a token is needed the hook
  auto-opens a separate terminal where the user types the password. Only a
  PBKDF2-SHA256 hash is stored; it is irreversible.
- **Fail closed.** No password set → protected zone stays locked and
  untrusted-origin writes/commands stay denied.

---

## Governance / best-effort

These reduce risk and guide cooperative agents, but are **not** hard walls. Do
not treat them as containment for a determined attacker.

- **Inter-agent communication rules are governance + best-effort.** The hook
  applies a best-effort gate on `Agent` / `Task` / `SendMessage` for untrusted
  origin, but hooks cannot truly stop one process from "talking" to another.
  Real containment of a hostile agent comes from the hard write/command gate
  above plus the audit workflow, not from the messaging matrix.
- **The audit-before-trust workflow is a process, not code.** New content lands
  in quarantine untrusted; a human runs a prompt-injection and malicious-code
  audit and only then promotes it by saying so in chat. The system cannot force
  the audit to happen or to be correct.
- **The in-folder `claude.md` is advisory.** A quarantine's own `claude.md` is
  itself untrusted-modifiable; if it conflicts with your global rules, the
  global rules win and the discrepancy is a finding.

---

## Key limitations (read these)

### (a) One Windows account = no OS boundary between agent and user

Under a single Windows account, **filesystem ACLs cannot distinguish the agent
from the user** — both run as the same principal with the same rights. The gate
is a cooperative `PreToolUse` control: it works because the agent's tool calls
flow through the hook, not because the OS forbids the write.

For **real** OS separation, use `setup-dedicated-user.ps1` to run agents under a
separate low-privilege Windows account. Only then can NTFS permissions hard-deny
that account write access to `~/.claude` and outside the project tree. Without
it, treat the gate as defense-in-depth against injection and accidents, not as a
sandbox against a fully hostile local process.

### (b) Inter-agent communication is not a hard wall

As above: the messaging matrix is governance plus a best-effort hook gate. A
malicious agent that ignores governance can still attempt to communicate; what
actually contains it is the write/command gate and the human audit.

### (c) Token integrity rests on the write-gate, not cryptography

The tokens are **not** HMAC-signed. A hook running in the same trust context as
the agent cannot hold a secret the agent could not also read — so any signing
key would be exfiltratable, making the signature security theater. Instead,
integrity comes from the **write-gate itself**: the token store lives in the
protected zone, an agent cannot forge or pre-create a valid single-use,
request-bound token without going through the password-issued path, and the gate
denies by default. The `requestHash` binding and single-use + TTL semantics stop
replay. This is a deliberate design choice, not an oversight.

### (d) The reparse-point check is scoped to `~/.claude`

To detect symlink/junction tricks that could redirect a protected-zone write
elsewhere, the hook checks for reparse points — but **only within the
`~/.claude` path**. This is intentional: scanning the whole project tree would
false-block legitimate writes when cloud-sync placeholders appear (e.g. a
files-on-demand provider that marks not-yet-downloaded files as reparse points).
Scoping
the check to the protected zone keeps protection where it matters without
breaking project writes on cloud-synced folders.

---

## Hardening (2026-07 audit)

A multi-agent adversarial review of the gate produced the following fixes. Each
has a regression test in `scripts/test/guard.tests.ps1` (self-contained; run it
with `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\test\guard.tests.ps1`).

- **Malformed `quarantine` no longer fails open.** `guard-config.json` whose
  `quarantine` is an array/object (not a string) previously stringified to a
  garbage path that matched nothing, silently disabling untrusted-origin
  detection. It is now rejected as not-a-string → fail-closed (no untrusted
  origin, and the `~/.claude` protection is unaffected regardless).
- **Extended-length / device path prefixes are rejected.** A `\\?\C:\...` or
  `\\.\...` path could survive `GetFullPath` un-normalized and slip a
  `~/.claude` write past the zone check. Such prefixes are now refused
  (fail-closed); plain UNC (`\\server\share`) still works.
- **The stamp carve-out is exact-path, not basename.** Only the exact
  `~/.claude/.trust-last-confirmed` is writable without a token; a same-named
  file in any subdirectory now requires one.
- **The 24h trust nag cannot be muted forever.** A tampered future-dated stamp
  is treated as stale, so `trust-check.ps1` keeps prompting.
- **Single-use token cannot be griefed.** A request whose `requestHash` does not
  match no longer deletes another request's valid token.
- **Installer fails closed.** `install.ps1` validates the merged `settings.json`
  round-trips and structurally contains both guard hooks before the atomic move;
  a bad merge aborts and leaves the working config untouched (never a silent
  fail-open where the guard just doesn't load).
- **Password hashing raised to PBKDF2-HMAC-SHA256 × 600,000** (OWASP 2023);
  existing hashes keep their stored iteration count and are re-hashed on the next
  `set`. Console unlock adds progressive backoff.

---

## Reporting

If you find a way to write `~/.claude` from an untrusted origin, replay a
consumed token, or run a shell from quarantine, that is a real bug — report it
with reproduction steps.
