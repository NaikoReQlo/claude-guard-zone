# guard-zone.ps1 - PreToolUse gate for protected-zone + untrusted-origin rules (CLAUDE.md global, section 7).
# Hardened model:
#  - ~/.claude is read-only for ALL agents; a write needs a SINGLE-USE token bound to the EXACT tool request (requestHash).
#  - Untrusted origin: token for any file write; HARD-BLOCK for shell (a shell could write ~/.claude undetected) and
#    token for inter-agent comms. Untrusted can NEVER write ~/.claude, even with a token.
#  - Trusted origin: free except writing ~/.claude (token). Trusted shell is free (your own session).
#  - Fail closed on internal error (trap) and on missing/invalid input.
#  - Token auto-prompt: opens a separate terminal where the user types the password; no agent ever sees it.
# Threat model: the adversary is an AGENT. Untrusted-origin = red team running from the quarantine CWD;
#   trusted-origin = a benign-but-possibly-prompt-injected agent. The gate defends ~/.claude against agent
#   writes without the password. OUT OF SCOPE: a human with interactive desktop control (can already keylog
#   / read memory) and a trusted user who deliberately sabotages their own config.
# Reparse handling: only inspected INSIDE ~/.claude (a junction planted in the zone = bypass attempt). Paths OUTSIDE
#   ~/.claude are never reparse-checked, so cloud Files-On-Demand placeholders don't false-block project writes.
# Companion: ~/.claude/guard.ps1 unlock <requestHash> writes .guard-unlock = {"expires","requestHash"} (compact JSON).
# Config: ~/.claude/guard-config.json = {"projectsRoot","quarantine"}. The quarantine path defines the untrusted origin.
#   If the config is missing/invalid/empty, $quarantine = $null and NOTHING is treated as untrusted-origin; the
#   ~/.claude protected-zone rules stay fully active and fail-closed regardless.
# ponytail: only the tools in the settings matcher reach this hook; new mutating tools must be added to that matcher.
# ponytail: request-bound single-use; token integrity rests on the write-gate (agents can't create .guard-unlock), not crypto.
# ponytail: requestHash computed lazily in RequireTokenOrPrompt - most calls Allow without it, and hashing
#   serializes the full tool_input (a large Write would be JSON-serialized + SHA-256'd on every gated call).
$ErrorActionPreference = 'Stop'
trap { @{ hookSpecificOutput = @{ hookEventName='PreToolUse'; permissionDecision='deny'; permissionDecisionReason='Guard error interno: fail-closed.' } } | ConvertTo-Json -Compress -Depth 6; exit 0 }

$sep        = [System.IO.Path]::DirectorySeparatorChar
$guard      = [System.IO.Path]::GetFullPath((Join-Path $env:USERPROFILE '.claude')).TrimEnd($sep)
$unlockFile = Join-Path $guard '.guard-unlock'
$pendingFile= Join-Path $guard '.guard-pending'
$marker     = Join-Path $guard '.guard-prompt-open'
$lockFile   = Join-Path $guard '.guard-unlock.lock'

function Emit($reason) {
    @{ hookSpecificOutput = @{ hookEventName='PreToolUse'; permissionDecision='deny'; permissionDecisionReason=$reason } } | ConvertTo-Json -Compress -Depth 6
    exit 0
}
function Allow { exit 0 }

function IsUnderPath([string]$path, [string]$root) {
    $p = [System.IO.Path]::GetFullPath($path).TrimEnd($sep)
    $r = [System.IO.Path]::GetFullPath($root).TrimEnd($sep)
    return $p.Equals($r, [System.StringComparison]::OrdinalIgnoreCase) -or `
           $p.StartsWith($r + $sep, [System.StringComparison]::OrdinalIgnoreCase)
}
function GetFullPathFromTool([string]$path, [string]$base) {
    if ([string]::IsNullOrWhiteSpace($path)) { throw 'missing path' }
    $c = $path
    # \\?\ and \\.\ extended-length/device prefixes survive GetFullPath un-normalized, so IsUnderPath
    # would fail to recognize a ~/.claude write disguised with them (e.g. \\?\C:\Users\...\.claude\x)
    # and wave it through as "outside the zone". Reject outright: fail-closed. (Plain UNC \\server\share
    # is NOT matched here and keeps working.)
    if ($c -match '^[\\/]{2}[\?\.][\\/]') { throw 'extended-length/device path prefix no permitido' }
    if (-not [System.IO.Path]::IsPathRooted($c)) { $c = Join-Path $base $c }
    return [System.IO.Path]::GetFullPath($c)
}
function ReparseInZone([string]$full) {   # reparse point planted at/under ~/.claude = bypass attempt
    if (-not (IsUnderPath $full $guard)) { return $false }
    $cur = $guard
    foreach ($part in ($full.Substring($guard.Length).TrimStart($sep) -split '[\\/]+')) {
        if (-not $part) { continue }
        $cur = Join-Path $cur $part
        if (Test-Path -LiteralPath $cur) {
            try { if ((((Get-Item -LiteralPath $cur -Force).Attributes) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $true } }
            catch { return $true }
        }
    }
    return $false
}
function GetSha256([string]$text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return (-join (($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($text))) | ForEach-Object { $_.ToString('x2') })) }
    finally { $sha.Dispose() }
}
# Serialize every token read/consume across processes: FileShare.None on $lockFile means a second hook
# process blocks here until the first releases, so check-then-delete of .guard-unlock cannot interleave.
function Invoke-TokenLocked([scriptblock]$body) {
    $lock = $null
    try { $lock = [System.IO.File]::Open($lockFile, 'OpenOrCreate', 'ReadWrite', 'None'); return [bool](& $body) }
    catch { return $false }
    finally { if ($lock) { $lock.Dispose() } }
}
function TryConsumeUnlock([string]$expectedHash) {
    Invoke-TokenLocked {
        if (-not (Test-Path -LiteralPath $unlockFile)) { return $false }
        $valid = $false; $consume = $false
        try {
            $t = (Get-Content -LiteralPath $unlockFile -Raw).Trim() | ConvertFrom-Json
            $consume = ([string]$t.requestHash -eq $expectedHash)   # only spend a token bound to THIS request
            $valid   = $consume -and ([datetimeoffset]::Parse([string]$t.expires) -gt [datetimeoffset]::Now)
        } catch { $consume = $true }   # corrupt token: inert, remove it so it can't wedge the gate
        # Spend ONLY our own (or corrupt) token. A mismatched hash must NOT delete another request's
        # valid token, or a concurrent gated op would DoS the one the user just unlocked.
        if ($consume) { try { [System.IO.File]::Delete($unlockFile) } catch { return $false } }
        return $valid
    }
}
function WritePendingRequest([string]$reason) {
    @{ expires=[datetimeoffset]::Now.AddMinutes(5).ToString('o'); requestHash=$script:requestHash; toolName=$script:tool; reason=$reason } |
        ConvertTo-Json -Compress -Depth 6 | Out-File -LiteralPath $pendingFile -Encoding ascii -NoNewline
}
function OpenUnlockTerminal([string]$reason) {
    WritePendingRequest $reason
    if ($env:GUARD_NO_SPAWN) { return }
    $fresh = $false
    if (Test-Path -LiteralPath $marker) { try { $fresh = ([datetimeoffset]::Parse((Get-Content -LiteralPath $marker -Raw).Trim()) -gt [datetimeoffset]::Now.AddMinutes(-5)) } catch {} }
    if ($fresh) { return }
    [datetimeoffset]::Now.ToString('o') | Out-File -LiteralPath $marker -Encoding ascii -NoNewline
    Start-Process -FilePath 'powershell' -WindowStyle Hidden -ErrorAction SilentlyContinue `
        -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-STA','-WindowStyle','Hidden','-File',(Join-Path $guard 'guard.ps1'),'unlock-gui',$script:requestHash)
}
function Test-UnlockToken([string]$expectedHash) {   # non-destructive: $true if a valid token for THIS request exists
    Invoke-TokenLocked {
        if (-not (Test-Path -LiteralPath $unlockFile)) { return $false }
        try {
            $t = (Get-Content -LiteralPath $unlockFile -Raw).Trim() | ConvertFrom-Json
            return ([datetimeoffset]::Parse([string]$t.expires) -gt [datetimeoffset]::Now) -and ([string]$t.requestHash -eq $expectedHash)
        } catch { return $false }
    }
}
function RequireTokenOrPrompt([string]$reason) {
    # Hash binds the token to this exact request: tool + cwd + full input, hashed only now that we know a token is needed.
    $script:requestHash = GetSha256 ((@{ toolName=$script:tool; cwd=$script:cwdFull; toolInput=$script:in.tool_input } | ConvertTo-Json -Compress -Depth 32))
    if (TryConsumeUnlock $script:requestHash) { Allow }
    OpenUnlockTerminal $reason
    # Block-wait for the user to type the password in the terminal, so the FIRST attempt succeeds with no
    # premature deny. Poll (non-destructively) for a token bound to THIS exact request. Fail-closed on timeout.
    # The settings.json hook 'timeout' must exceed $waitSecs so the harness does not kill us mid-wait.
    $waitSecs = 90; if ($env:GUARD_WAIT_SECONDS) { try { $waitSecs = [int]$env:GUARD_WAIT_SECONDS } catch {} }
    $deadline = [datetimeoffset]::Now.AddSeconds($waitSecs)
    while ([datetimeoffset]::Now -lt $deadline) {
        Start-Sleep -Milliseconds 500
        if (Test-UnlockToken $script:requestHash) { if (TryConsumeUnlock $script:requestHash) { Allow } }
    }
    Emit "$reason No se ingreso la contrasena a tiempo ($waitSecs s). Reintenta cuando estes listo."
}

$raw = [Console]::In.ReadToEnd()
if (-not $raw) { Emit 'Entrada vacia al hook: fail-closed.' }
try { $in = $raw | ConvertFrom-Json } catch { Emit 'JSON invalido al hook: fail-closed.' }
$tool = [string]$in.tool_name
if (-not $tool) { Emit 'tool_name ausente: fail-closed.' }

$cwd = $in.cwd; if (-not $cwd) { $cwd = $env:CLAUDE_PROJECT_DIR }; if (-not $cwd) { $cwd = (Get-Location).Path }
try { $cwdFull = [System.IO.Path]::GetFullPath([string]$cwd) } catch { Emit 'cwd invalido: fail-closed.' }

# Load the untrusted-origin (quarantine) path from runtime config. Missing/invalid/empty => no untrusted origin.
$quarantine = $null
$cfgPath = Join-Path $env:USERPROFILE '.claude\guard-config.json'
if (Test-Path -LiteralPath $cfgPath) {
    try {
        $cfgRaw = (Get-Content -LiteralPath $cfgPath -Raw)
        if ($cfgRaw -and $cfgRaw.Trim()) {
            $cfg = $cfgRaw | ConvertFrom-Json
            # quarantine MUST be a single string. An array/object would stringify to a space-joined
            # garbage path that IsUnderPath never matches -> untrusted origin silently fails open.
            # Reject anything that isn't a real string: fail-closed (no quarantine => nothing untrusted,
            # but the ~/.claude protected-zone rules below stay fully active regardless).
            if ($cfg.quarantine -is [string] -and $cfg.quarantine.Trim()) {
                $quarantine = [System.IO.Path]::GetFullPath($cfg.quarantine.Trim()).TrimEnd($sep)
            }
        }
    } catch { $quarantine = $null }
}
$untrusted  = ([string]$env:GUARD_ORIGIN -match '^(1|true|untrusted)$') -or `
              ((-not [string]::IsNullOrWhiteSpace($quarantine)) -and (IsUnderPath $cwdFull $quarantine))

$fileWriteTools = @('Write','Edit','MultiEdit','NotebookEdit')
$shellTools     = @('Bash','PowerShell')
$agentTools     = @('Agent','Task','SendMessage')

if ($fileWriteTools -contains $tool) {
    $fp = if ($tool -eq 'NotebookEdit') { $in.tool_input.notebook_path } else { $in.tool_input.file_path }
    try { $full = GetFullPathFromTool ([string]$fp) $cwdFull } catch { Emit 'Ruta de escritura ausente/invalida: fail-closed.' }
    $globalTarget = (IsUnderPath $full $guard)
    if ($globalTarget) {
        if (ReparseInZone $full) { Emit 'Reparse point dentro de ~/.claude: bloqueado (posible bypass del directorio protegido).' }
        if ($untrusted) { Emit 'Zona NO confiable NO puede escribir en ~/.claude, ni con contrasena. Bloqueado sin desbloqueo posible.' }
        # 24h stamp carve-out: EXACT path only, not just basename. A basename match would let an
        # agent write a file named .trust-last-confirmed in any ~/.claude subdir without a token.
        if ($full -ieq (Join-Path $guard '.trust-last-confirmed')) { Allow }
        RequireTokenOrPrompt '~/.claude es zona protegida (solo lectura para agentes): escribir requiere contrasena.'
    }
    if ($untrusted) { RequireTokenOrPrompt 'Zona NO confiable: requiere contrasena para escribir archivos.' }
    Allow   # trusted writing outside ~/.claude
}

if ($shellTools -contains $tool) {
    if ($untrusted) { Emit 'Zona NO confiable no puede ejecutar shell: un comando arbitrario podria escribir ~/.claude sin que PreToolUse lo compruebe. Bloqueado.' }
    Allow   # trusted shell is free
}

if ($agentTools -contains $tool) {
    if ($untrusted) { RequireTokenOrPrompt 'Zona NO confiable: requiere contrasena para comunicarse con agentes.' }
    Allow   # trusted comms free (cross-to-global agent = governance, section 7)
}

Allow   # only matcher-listed tools reach here; anything else is non-mutating -> allow
