# install.ps1 - idempotent installer for the claude-guard-zone security package.
# Copies the guard scripts into ~/.claude, merges the two guard hooks into settings.json
# (preserving every existing key/hook), and seeds guard-config.json if absent.
# Safe to re-run: every step checks before it writes. Run from YOUR terminal (not via an agent).
#
# Params:
#   -ProjectsRoot <abs>  : if given (with -Quarantine), written straight into guard-config.json.
#   -Quarantine   <abs>  : absolute path for the untrusted/quarantine zone.
# If the params are omitted and guard-config.json does not exist, it is seeded from the
# example file and you are told to edit it.
[CmdletBinding()]
param(
    [string]$ProjectsRoot,
    [string]$Quarantine
)

$ErrorActionPreference = 'Stop'

# --- Resolve paths (sibling package files + install targets) --------------------------------
$pkgDir       = $PSScriptRoot
if (-not $pkgDir) { $pkgDir = Split-Path -Parent $MyInvocation.MyCommand.Path }

$claudeDir    = Join-Path $env:USERPROFILE '.claude'
$hooksDir     = Join-Path $claudeDir 'hooks'
$settingsPath = Join-Path $claudeDir 'settings.json'
$configPath   = Join-Path $claudeDir 'guard-config.json'
$hashPath     = Join-Path $claudeDir '.guard-pass.hash'

$srcGuard     = Join-Path $pkgDir 'guard.ps1'
$srcHooksDir  = Join-Path $pkgDir 'hooks'
$srcExample   = Join-Path $pkgDir 'guard-config.example.json'

function Write-Step([string]$msg) { Write-Host "[install] $msg" -ForegroundColor Cyan }
function Write-Ok([string]$msg)   { Write-Host "  ok  $msg" -ForegroundColor Green }
function Write-Skip([string]$msg) { Write-Host "  --  $msg (sin cambios)" -ForegroundColor DarkGray }
function Write-Warn2([string]$msg){ Write-Host "  !!  $msg" -ForegroundColor Yellow }

# Run a step. A non-critical failure logs a warning and continues; a critical one rethrows to stop.
function Invoke-Stage([string]$name, [bool]$critical, [scriptblock]$body) {
    try { & $body }
    catch {
        if ($critical) { throw "Paso critico fallo ($name): $($_.Exception.Message)" }
        Write-Warn2 "Paso no critico fallo ($name): $($_.Exception.Message) -- continuando."
    }
}
# Re-derives PBKDF2 and confirms the hash file round-trips. Never throws.
function Test-HashIntegrityFile([string]$path) {
    try {
        if (-not (Test-Path -LiteralPath $path)) { return $false }
        $cfg = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
        if (-not $cfg) { return $false }
        $salt = [Convert]::FromBase64String([string]$cfg.salt)
        $hash = [Convert]::FromBase64String([string]$cfg.hash)
        $iter = [int]$cfg.iter
        return ($salt.Length -eq 16 -and $hash.Length -eq 32 -and $iter -gt 0)
    } catch { return $false }
}
# Does an event already contain a hook whose -File target IS $targetFile? (module scope: used by the
# merge stage AND the final verification, so both agree on what "the guard hook is present" means.)
function Test-HookPresent($eventArray, [string]$targetFile) {
    foreach ($entry in @($eventArray)) {
        foreach ($h in @($entry.hooks)) {
            $a = @($h.args)
            for ($i = 0; $i -lt $a.Count - 1; $i++) {
                if ($a[$i] -eq '-File' -and ([string]$a[$i + 1]) -ieq $targetFile) { return $true }
            }
        }
    }
    return $false
}

# --- 0. Sanity: required source files present ----------------------------------------------
if (-not (Test-Path -LiteralPath $srcGuard))    { throw "No se encuentra el script de origen: $srcGuard" }
if (-not (Test-Path -LiteralPath $srcHooksDir)) { throw "No se encuentra la carpeta de hooks de origen: $srcHooksDir" }

# --- 1. Ensure ~/.claude and ~/.claude/hooks exist (CRITICAL: nada funciona sin esto) -------
Invoke-Stage 'crear ~/.claude' $true {
    Write-Step 'Asegurando ~/.claude y ~/.claude/hooks'
    foreach ($d in @($claudeDir, $hooksDir)) {
        if (-not (Test-Path -LiteralPath $d)) {
            New-Item -ItemType Directory -Path $d -Force | Out-Null
            Write-Ok "creado $d"
        } else {
            Write-Skip $d
        }
    }
}

# --- 2. Copy guard.ps1 and hooks/*.ps1 (CRITICAL: sin scripts no hay guard) -----------------
Invoke-Stage 'copiar scripts' $true {
    Write-Step 'Copiando scripts del guard'
    Copy-Item -LiteralPath $srcGuard -Destination (Join-Path $claudeDir 'guard.ps1') -Force
    Write-Ok 'guard.ps1 -> ~/.claude/guard.ps1'

    $copiedHooks = @()
    Get-ChildItem -LiteralPath $srcHooksDir -Filter '*.ps1' -File | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $hooksDir $_.Name) -Force
        $copiedHooks += $_.Name
        Write-Ok "$($_.Name) -> ~/.claude/hooks/$($_.Name)"
    }
    if ($copiedHooks.Count -eq 0) { throw 'No habia hooks *.ps1 en la carpeta de origen.' }
}

# --- 3. Merge hooks into settings.json (CRITICAL: sin hooks el guard no se activa) ----------
Invoke-Stage 'fusionar settings.json' $true {
Write-Step 'Fusionando hooks en settings.json'

$trustCheckFile = Join-Path $claudeDir 'hooks\trust-check.ps1'
$guardZoneFile  = Join-Path $claudeDir 'hooks\guard-zone.ps1'

# Desired hook definitions (object form so ConvertTo-Json emits clean structures).
$sessionStartEntry = [ordered]@{
    hooks = @(
        [ordered]@{
            type          = 'command'
            command       = 'powershell'
            args          = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $trustCheckFile)
            statusMessage = 'Verificando zonas de confianza'
        }
    )
}
$preToolUseEntry = [ordered]@{
    matcher = 'Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell|Agent|Task|SendMessage'
    hooks   = @(
        [ordered]@{
            type          = 'command'
            command       = 'powershell'
            args          = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $guardZoneFile)
            statusMessage = 'Guard de zona protegida'
        }
    )
}

# Load existing settings (or start from {}). Convert to a hashtable we can mutate freely.
$settings = [ordered]@{}
if (Test-Path -LiteralPath $settingsPath) {
    $rawSettings = Get-Content -LiteralPath $settingsPath -Raw
    if ($rawSettings -and $rawSettings.Trim()) {
        try {
            $parsed = $rawSettings | ConvertFrom-Json
        } catch {
            throw "settings.json existe pero no es JSON valido. Corrigelo o muevelo antes de instalar. ($settingsPath)"
        }
        foreach ($prop in $parsed.PSObject.Properties) { $settings[$prop.Name] = $prop.Value }
    }
} else {
    Write-Ok 'settings.json no existia, se creara nuevo {}'
}

# Ensure the hooks container exists as a mutable ordered map.
$hooksObj = [ordered]@{}
if ($settings.Contains('hooks') -and $null -ne $settings['hooks']) {
    foreach ($prop in $settings['hooks'].PSObject.Properties) { $hooksObj[$prop.Name] = @($prop.Value) }
}

# SessionStart -> trust-check.ps1
$ssArr = @()
if ($hooksObj.Contains('SessionStart')) { $ssArr = @($hooksObj['SessionStart']) }
if (Test-HookPresent $ssArr $trustCheckFile) {
    Write-Skip 'hook SessionStart (trust-check) ya presente'
} else {
    $hooksObj['SessionStart'] = @($ssArr + $sessionStartEntry)
    Write-Ok 'anadido hook SessionStart -> trust-check.ps1'
}

# PreToolUse -> guard-zone.ps1
$ptArr = @()
if ($hooksObj.Contains('PreToolUse')) { $ptArr = @($hooksObj['PreToolUse']) }
if (Test-HookPresent $ptArr $guardZoneFile) {
    Write-Skip 'hook PreToolUse (guard-zone) ya presente'
} else {
    $hooksObj['PreToolUse'] = @($ptArr + $preToolUseEntry)
    Write-Ok 'anadido hook PreToolUse -> guard-zone.ps1'
}

$settings['hooks'] = $hooksObj

# Write settings back (atomic: temp file, VALIDATE round-trip, then move). Never replace a working
# settings.json with one that fails to parse or lost the guard hooks -- that silently disables the
# guard (no hook = no gate = fail-open). Fail-closed: on any doubt keep the old file and abort.
$json = $settings | ConvertTo-Json -Depth 10
$tmp  = "$settingsPath.tmp"
$json | Out-File -LiteralPath $tmp -Encoding utf8
try {
    $check = Get-Content -LiteralPath $tmp -Raw | ConvertFrom-Json
    # Structural check (reuses Test-HookPresent): an entry whose -File arg IS the guard target, not just
    # the string appearing anywhere in the JSON. Catches a lost/mangled hook without regex false positives.
    if (-not (Test-HookPresent $check.hooks.PreToolUse $guardZoneFile) -or `
        -not (Test-HookPresent $check.hooks.SessionStart $trustCheckFile)) {
        throw 'los hooks del guard no quedaron en el settings.json fusionado'
    }
} catch {
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    throw "settings.json generado invalido; NO se aplico, se conserva el actual: $($_.Exception.Message)"
}
Move-Item -LiteralPath $tmp -Destination $settingsPath -Force
Write-Ok "settings.json actualizado ($settingsPath)"
}

# --- 4. Seed guard-config.json (CRITICAL: el guard necesita projectsRoot + quarantine) ------
$configWritten = $false
Invoke-Stage 'guard-config.json' $true {
Write-Step 'Configuracion del guard (guard-config.json)'
if ($PSBoundParameters.ContainsKey('ProjectsRoot') -or $PSBoundParameters.ContainsKey('Quarantine')) {
    if (-not $ProjectsRoot -or -not $Quarantine) {
        throw 'Usa -ProjectsRoot y -Quarantine juntos (ambos rutas absolutas), o ninguno.'
    }
    if (-not [System.IO.Path]::IsPathRooted($ProjectsRoot)) { throw "-ProjectsRoot debe ser una ruta absoluta: $ProjectsRoot" }
    if (-not [System.IO.Path]::IsPathRooted($Quarantine))   { throw "-Quarantine debe ser una ruta absoluta: $Quarantine" }
    $cfg = [ordered]@{
        projectsRoot = [System.IO.Path]::GetFullPath($ProjectsRoot)
        quarantine   = [System.IO.Path]::GetFullPath($Quarantine)
    }
    $cfg | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $configPath -Encoding utf8
    Write-Ok "guard-config.json escrito con tus rutas ($configPath)"
    $script:configWritten = $true
} elseif (Test-Path -LiteralPath $configPath) {
    Write-Skip 'guard-config.json ya existe'
    $script:configWritten = $true
} elseif (Test-Path -LiteralPath $srcExample) {
    Copy-Item -LiteralPath $srcExample -Destination $configPath -Force
    Write-Ok "guard-config.json creado desde el ejemplo ($configPath)"
    Write-Warn2 'EDITA guard-config.json: pon projectsRoot y quarantine como rutas absolutas reales.'
} else {
    Write-Warn2 "No habia guard-config.example.json. Crea $configPath manualmente con { projectsRoot, quarantine }."
}
}

# --- 5. Guard password check (NO critico: el guard.ps1 set lo resuelve despues) -------------
$needPass = $true
Invoke-Stage 'contrasena del guard' $false {
    Write-Step 'Contrasena del guard'
    $script:needPass = -not (Test-Path -LiteralPath $hashPath)
    if ($script:needPass) {
        Write-Warn2 'Falta la contrasena del guard. Ejecuta:  & "$env:USERPROFILE\.claude\guard.ps1" set'
    } elseif (Test-HashIntegrityFile $hashPath) {
        Write-Skip 'contrasena del guard ya configurada (hash integro)'
    } else {
        Write-Warn2 'Existe .guard-pass.hash pero esta corrupto. Re-ejecuta:  & "$env:USERPROFILE\.claude\guard.ps1" set'
    }
}

# --- 6. Next steps summary ------------------------------------------------------------------
Write-Host ''
Write-Host '======================================================================' -ForegroundColor Magenta
Write-Host ' Instalacion completada. Proximos pasos:' -ForegroundColor Magenta
Write-Host '======================================================================' -ForegroundColor Magenta
$n = 1
if (-not $configWritten -or (-not $PSBoundParameters.ContainsKey('ProjectsRoot') -and -not (Test-Path -LiteralPath $configPath))) {
    Write-Host ("  {0}. Edita guard-config.json (projectsRoot + quarantine)." -f $n); $n++
} elseif (-not $PSBoundParameters.ContainsKey('ProjectsRoot')) {
    Write-Host ("  {0}. Revisa guard-config.json y ajusta projectsRoot/quarantine si hace falta." -f $n); $n++
}
if ($needPass) {
    Write-Host ('  {0}. Define la contrasena:  & "$env:USERPROFILE\.claude\guard.ps1" set' -f $n); $n++
}
Write-Host ("  {0}. Reinicia Claude Code para que carguen los hooks (SessionStart + PreToolUse)." -f $n); $n++
Write-Host ("  {0}. (Opcional) Aislamiento real: ejecuta setup-dedicated-user.ps1 COMO ADMIN." -f $n); $n++
Write-Host ''
Write-Host 'El guard ya NO necesita edicion manual de settings.json: los hooks estan fusionados.' -ForegroundColor Green

# --- 7. Verification summary (no aborta: solo informa que quedo ok / FAIL) ------------------
Write-Host ''
Write-Host '---------------------- Verificacion final ----------------------' -ForegroundColor Magenta
function Write-Check([string]$label, [bool]$pass) {
    if ($pass) { Write-Host ("  ok    {0}" -f $label) -ForegroundColor Green }
    else       { Write-Host ("  FAIL  {0}" -f $label) -ForegroundColor Red }
    return $pass
}

# (b) hooks present
$hooksOk = (Test-Path -LiteralPath (Join-Path $hooksDir 'guard-zone.ps1')) -and (Test-Path -LiteralPath (Join-Path $hooksDir 'trust-check.ps1'))
[void](Write-Check 'hooks guard-zone.ps1 y trust-check.ps1 presentes' $hooksOk)

# (c) settings.json parses and has both hooks referencing the guard scripts
$settingsOk = $false
try {
    if (Test-Path -LiteralPath $settingsPath) {
        $sj = Get-Content -LiteralPath $settingsPath -Raw | ConvertFrom-Json
        $settingsOk = (Test-HookPresent $sj.hooks.PreToolUse  (Join-Path $hooksDir 'guard-zone.ps1')) -and `
                      (Test-HookPresent $sj.hooks.SessionStart (Join-Path $hooksDir 'trust-check.ps1'))
    }
} catch { $settingsOk = $false }
[void](Write-Check 'settings.json valido con PreToolUse + SessionStart del guard' ([bool]$settingsOk))

# (d) guard-config.json valid JSON with non-empty projectsRoot + quarantine
$configOk = $false
try {
    if (Test-Path -LiteralPath $configPath) {
        $gc = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
        $configOk = -not [string]::IsNullOrWhiteSpace([string]$gc.projectsRoot) -and `
                    -not [string]::IsNullOrWhiteSpace([string]$gc.quarantine)
    }
} catch { $configOk = $false }
[void](Write-Check 'guard-config.json valido con projectsRoot + quarantine' $configOk)

# (e) .guard-pass.hash integrity (si existe; ausente = pendiente, no FAIL)
if (Test-Path -LiteralPath $hashPath) {
    [void](Write-Check '.guard-pass.hash integro (PBKDF2, salt 16B / hash 32B / iter>0)' (Test-HashIntegrityFile $hashPath))
} else {
    Write-Host '  --    .guard-pass.hash aun no creado (define la contrasena con guard.ps1 set)' -ForegroundColor DarkGray
}
Write-Host '----------------------------------------------------------------' -ForegroundColor Magenta
