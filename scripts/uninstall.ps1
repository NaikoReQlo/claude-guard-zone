# uninstall.ps1 - removes the claude-guard-zone hooks and copied scripts from ~/.claude.
# It surgically strips ONLY the two guard hooks (SessionStart -> trust-check.ps1,
# PreToolUse -> guard-zone.ps1) from settings.json, preserving every other key and hook.
# It deletes the copied scripts with [System.IO.File]::Delete (sandbox-safe; never Remove-Item).
# guard-config.json and ~/.claude/CLAUDE.md are LEFT IN PLACE on purpose (see notes at the end).
# Run from YOUR terminal (not via an agent).
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$claudeDir    = Join-Path $env:USERPROFILE '.claude'
$hooksDir     = Join-Path $claudeDir 'hooks'
$settingsPath = Join-Path $claudeDir 'settings.json'

$trustCheckFile = Join-Path $claudeDir 'hooks\trust-check.ps1'
$guardZoneFile  = Join-Path $claudeDir 'hooks\guard-zone.ps1'

function Write-Step([string]$msg) { Write-Host "[uninstall] $msg" -ForegroundColor Cyan }
function Write-Ok([string]$msg)   { Write-Host "  ok  $msg" -ForegroundColor Green }
function Write-Skip([string]$msg) { Write-Host "  --  $msg (sin cambios)" -ForegroundColor DarkGray }

# --- Helper: does this hook entry's hooks[] run the given -File target? ----------------------
function Test-EntryTargets($entry, [string]$targetFile) {
    foreach ($h in @($entry.hooks)) {
        $a = @($h.args)
        for ($i = 0; $i -lt $a.Count - 1; $i++) {
            if ($a[$i] -eq '-File' -and ([string]$a[$i + 1]) -ieq $targetFile) { return $true }
        }
    }
    return $false
}

# --- Delete a file safely (no Remove-Item; sandbox-friendly) --------------------------------
function Remove-FileSafe([string]$path, [string]$label) {
    if (Test-Path -LiteralPath $path) {
        try {
            [System.IO.File]::Delete($path)
            Write-Ok "borrado $label"
        } catch {
            Write-Host "  !!  no se pudo borrar $label : $($_.Exception.Message)" -ForegroundColor Yellow
        }
    } else {
        Write-Skip "$label no existe"
    }
}

# --- 1. Strip guard hooks from settings.json -----------------------------------------------
Write-Step 'Quitando hooks del guard de settings.json'
if (-not (Test-Path -LiteralPath $settingsPath)) {
    Write-Skip 'settings.json no existe'
} else {
    $raw = Get-Content -LiteralPath $settingsPath -Raw
    if (-not $raw -or -not $raw.Trim()) {
        Write-Skip 'settings.json vacio'
    } else {
        try {
            $parsed = $raw | ConvertFrom-Json
        } catch {
            throw "settings.json no es JSON valido; no se toca. Editalo a mano. ($settingsPath)"
        }

        # Rebuild as an ordered map so we can write it back preserving the rest.
        $settings = [ordered]@{}
        foreach ($prop in $parsed.PSObject.Properties) { $settings[$prop.Name] = $prop.Value }

        $changed = $false
        if ($settings.Contains('hooks') -and $null -ne $settings['hooks']) {
            $hooksObj = [ordered]@{}
            foreach ($prop in $settings['hooks'].PSObject.Properties) { $hooksObj[$prop.Name] = @($prop.Value) }

            # Filter SessionStart entries that target trust-check.ps1
            if ($hooksObj.Contains('SessionStart')) {
                $before = @($hooksObj['SessionStart'])
                $kept   = @($before | Where-Object { -not (Test-EntryTargets $_ $trustCheckFile) })
                if ($kept.Count -ne $before.Count) {
                    $changed = $true
                    Write-Ok "quitado hook SessionStart -> trust-check.ps1 ($($before.Count - $kept.Count))"
                }
                if ($kept.Count -gt 0) { $hooksObj['SessionStart'] = $kept } else { $hooksObj.Remove('SessionStart') }
            }

            # Filter PreToolUse entries that target guard-zone.ps1
            if ($hooksObj.Contains('PreToolUse')) {
                $before = @($hooksObj['PreToolUse'])
                $kept   = @($before | Where-Object { -not (Test-EntryTargets $_ $guardZoneFile) })
                if ($kept.Count -ne $before.Count) {
                    $changed = $true
                    Write-Ok "quitado hook PreToolUse -> guard-zone.ps1 ($($before.Count - $kept.Count))"
                }
                if ($kept.Count -gt 0) { $hooksObj['PreToolUse'] = $kept } else { $hooksObj.Remove('PreToolUse') }
            }

            if ($hooksObj.Count -gt 0) { $settings['hooks'] = $hooksObj } else { $settings.Remove('hooks') }
        }

        if ($changed) {
            $json = $settings | ConvertTo-Json -Depth 10
            $tmp  = "$settingsPath.tmp"
            $json | Out-File -LiteralPath $tmp -Encoding utf8
            Move-Item -LiteralPath $tmp -Destination $settingsPath -Force
            Write-Ok "settings.json reescrito (resto de claves/hooks intactos)"
        } else {
            Write-Skip 'no habia hooks del guard en settings.json'
        }
    }
}

# --- 2. Delete copied scripts ---------------------------------------------------------------
Write-Step 'Borrando scripts copiados'
Remove-FileSafe (Join-Path $claudeDir 'guard.ps1')      'guard.ps1'
Remove-FileSafe $guardZoneFile                          'hooks/guard-zone.ps1'
Remove-FileSafe $trustCheckFile                         'hooks/trust-check.ps1'

# --- 3. Final notes -------------------------------------------------------------------------
Write-Host ''
Write-Host '======================================================================' -ForegroundColor Magenta
Write-Host ' Desinstalacion completada.' -ForegroundColor Magenta
Write-Host '======================================================================' -ForegroundColor Magenta
Write-Host ' Se conservan a proposito (borralos a mano si quieres limpieza total):'
Write-Host ('   - guard-config.json     : "{0}\guard-config.json"' -f $claudeDir)
Write-Host ('   - CLAUDE.md             : "{0}\CLAUDE.md"' -f $claudeDir)
Write-Host ('   - .guard-pass.hash      : "{0}\.guard-pass.hash" (contrasena del guard)' -f $claudeDir)
Write-Host ''
Write-Host ' Para borrarlos manualmente (PowerShell):' -ForegroundColor DarkGray
Write-Host ('   [System.IO.File]::Delete("{0}\guard-config.json")' -f $claudeDir) -ForegroundColor DarkGray
Write-Host ('   [System.IO.File]::Delete("{0}\.guard-pass.hash")'  -f $claudeDir) -ForegroundColor DarkGray
Write-Host ''
Write-Host ' Reinicia Claude Code para que deje de cargar los hooks eliminados.' -ForegroundColor Green
Write-Host ' Si usaste setup-dedicated-user.ps1, revierte las ACL con:' -ForegroundColor Green
Write-Host ('   icacls "{0}" /reset /T /C' -f $claudeDir) -ForegroundColor Green
