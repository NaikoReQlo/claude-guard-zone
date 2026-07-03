# guard.tests.ps1 - self-contained integration tests for claude-guard-zone.
# Runs the real hooks/guard.ps1 against an ISOLATED fake home (USERPROFILE override), so it is safe to
# run anywhere and never touches your real ~/.claude. No external deps, no personal paths.
#   Usage:  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\test\guard.tests.ps1
# Exit code 0 = all pass, 1 = at least one failure.
$ErrorActionPreference = 'Stop'
$scripts   = Split-Path -Parent $PSScriptRoot           # ...\scripts
$guardZone = Join-Path $scripts 'hooks\guard-zone.ps1'
$trustChk  = Join-Path $scripts 'hooks\trust-check.ps1'
$guardPs1  = Join-Path $scripts 'guard.ps1'
$installPs = Join-Path $scripts 'install.ps1'

$home2   = Join-Path $env:TEMP ('guard-tests-home-' + [guid]::NewGuid().ToString('N'))
$quar    = Join-Path $env:TEMP ('guard-tests-quar-' + [guid]::NewGuid().ToString('N'))
$trusted = Join-Path $env:TEMP ('guard-tests-trusted-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force "$home2\.claude" | Out-Null
New-Item -ItemType Directory -Force $quar    | Out-Null
New-Item -ItemType Directory -Force $trusted | Out-Null
@{ projectsRoot = $env:TEMP; quarantine = $quar } | ConvertTo-Json -Compress | Out-File "$home2\.claude\guard-config.json" -Encoding ascii

$fails = @()
function Check([string]$n, [bool]$c) { if ($c) { "  PASS $n" } else { $script:fails += $n; "  FAIL $n" } }
function J([string]$s) { $s -replace '\\','\\\\' }

# Invoke guard-zone.ps1 as the harness would: JSON on stdin, isolated USERPROFILE, no GUI spawn.
function Gate([string]$json) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'powershell'
    $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$guardZone`""
    $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.UseShellExecute = $false
    $psi.EnvironmentVariables['USERPROFILE']       = $home2
    $psi.EnvironmentVariables['GUARD_NO_SPAWN']    = '1'
    $psi.EnvironmentVariables['GUARD_WAIT_SECONDS']= '1'
    $p = [System.Diagnostics.Process]::Start($psi)
    $p.StandardInput.Write($json); $p.StandardInput.Close()
    $o = $p.StandardOutput.ReadToEnd(); $p.WaitForExit(); return $o
}
function Guard([string]$mode) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName='powershell'; $psi.Arguments="-NoProfile -ExecutionPolicy Bypass -File `"$guardPs1`" $mode"
    $psi.RedirectStandardOutput=$true; $psi.UseShellExecute=$false; $psi.EnvironmentVariables['USERPROFILE']=$home2
    $p=[System.Diagnostics.Process]::Start($psi); $o=$p.StandardOutput.ReadToEnd(); $p.WaitForExit(); return $o
}
function TrustCheck {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName='powershell'; $psi.Arguments="-NoProfile -ExecutionPolicy Bypass -File `"$trustChk`""
    $psi.RedirectStandardOutput=$true; $psi.UseShellExecute=$false; $psi.EnvironmentVariables['USERPROFILE']=$home2
    $p=[System.Diagnostics.Process]::Start($psi); $o=$p.StandardOutput.ReadToEnd(); $p.WaitForExit(); return $o
}
$claudeFile = "$home2\.claude\settings.json"

Write-Host 'Core allow/deny matrix'
Check 'trusted write outside ~/.claude -> allow' ([string]::IsNullOrWhiteSpace(
    (Gate ('{"tool_name":"Write","cwd":"'+(J $trusted)+'","tool_input":{"file_path":"'+(J "$trusted\a.txt")+'","content":"x"}}'))))
Check 'trusted write to ~/.claude -> deny (token required)' (
    (Gate ('{"tool_name":"Write","cwd":"'+(J $trusted)+'","tool_input":{"file_path":"'+(J $claudeFile)+'","content":"x"}}')) -match 'deny')
Check 'untrusted shell -> hard deny' (
    (Gate ('{"tool_name":"PowerShell","cwd":"'+(J $quar)+'","tool_input":{"command":"whoami"}}')) -match 'deny')
Check 'untrusted write to ~/.claude -> absolute deny' (
    (Gate ('{"tool_name":"Write","cwd":"'+(J $quar)+'","tool_input":{"file_path":"'+(J $claudeFile)+'","content":"x"}}')) -match 'deny')
Check 'non-mutating Read -> allow' ([string]::IsNullOrWhiteSpace(
    (Gate ('{"tool_name":"Read","cwd":"'+(J $trusted)+'","tool_input":{"file_path":"'+(J "$trusted\a.txt")+'"}}'))))
Check 'invalid JSON -> fail-closed deny' ((Gate 'not json') -match 'deny')

Write-Host 'Hardening regressions'
# F6: \\?\ extended-length prefix must not disguise a ~/.claude write as outside the zone.
Check 'F6 \\?\ prefix into ~/.claude -> deny' (
    (Gate ('{"tool_name":"Write","cwd":"'+(J $trusted)+'","tool_input":{"file_path":"'+(J ('\\?\'+$claudeFile))+'","content":"x"}}')) -match 'deny')
Check 'F6 legitimate UNC path -> allow (not over-blocked)' ([string]::IsNullOrWhiteSpace(
    (Gate ('{"tool_name":"Write","cwd":"'+(J $trusted)+'","tool_input":{"file_path":"\\\\server\\share\\a.txt","content":"x"}}'))))
# F3: stamp carve-out is EXACT path; a same-named file in a subdir is NOT carved out.
Check 'F3 stamp exact path -> allow' ([string]::IsNullOrWhiteSpace(
    (Gate ('{"tool_name":"Write","cwd":"'+(J $trusted)+'","tool_input":{"file_path":"'+(J "$home2\.claude\.trust-last-confirmed")+'","content":"2026-01-01T00:00:00Z"}}'))))
Check 'F3 stamp in subdir -> deny (no carve-out)' (
    (Gate ('{"tool_name":"Write","cwd":"'+(J $trusted)+'","tool_input":{"file_path":"'+(J "$home2\.claude\sub\.trust-last-confirmed")+'","content":"x"}}')) -match 'deny')
# F1: a malformed (array) quarantine must not disable ~/.claude protection.
'{"quarantine":["a","b"],"projectsRoot":"x"}' | Out-File "$home2\.claude\guard-config.json" -Encoding ascii
Check 'F1 array quarantine: ~/.claude still protected' (
    (Gate ('{"tool_name":"Write","cwd":"'+(J $trusted)+'","tool_input":{"file_path":"'+(J $claudeFile)+'","content":"x"}}')) -match 'deny')
@{ projectsRoot=$env:TEMP; quarantine=$quar } | ConvertTo-Json -Compress | Out-File "$home2\.claude\guard-config.json" -Encoding ascii
# F2: a token bound to a different request must not be spent by a mismatched request (no DoS).
@{ expires=[datetimeoffset]::Now.AddMinutes(5).ToString('o'); requestHash='OTHER_REQUEST' } |
    ConvertTo-Json -Compress | Out-File "$home2\.claude\.guard-unlock" -Encoding ascii
$null = Gate ('{"tool_name":"Write","cwd":"'+(J $trusted)+'","tool_input":{"file_path":"'+(J $claudeFile)+'","content":"x"}}')
Check 'F2 mismatched request does not consume another token' (Test-Path "$home2\.claude\.guard-unlock")
Remove-Item "$home2\.claude\.guard-unlock" -Force -ErrorAction SilentlyContinue

Write-Host 'trust-check + guard.ps1'
'3000-01-01T00:00:00Z' | Out-File "$home2\.claude\.trust-last-confirmed" -Encoding ascii
Check 'F3 future stamp -> still nags (cannot be silenced)' ((TrustCheck) -match 'ZONAS DE CONFIANZA')
[datetimeoffset]::Now.ToString('o') | Out-File "$home2\.claude\.trust-last-confirmed" -Encoding ascii
Check 'fresh stamp -> silent' ([string]::IsNullOrWhiteSpace((TrustCheck)))
Check 'guard.ps1 status (no password) -> reports not configured' ((Guard 'status') -match 'NO configurada')
Check 'guard.ps1 lock -> BLOQUEADO' ((Guard 'lock') -match 'BLOQUEADO')

Write-Host 'Syntax'
foreach ($f in @($guardZone, $trustChk, $guardPs1, $installPs)) {
    $t=$null; $e=$null; [System.Management.Automation.Language.Parser]::ParseFile($f,[ref]$t,[ref]$e) | Out-Null
    Check ("parses: " + (Split-Path -Leaf $f)) ($e.Count -eq 0)
}

Write-Host ''
Remove-Item $home2, $quar, $trusted -Recurse -Force -ErrorAction SilentlyContinue
if ($fails.Count -eq 0) { Write-Host 'ALL GUARD TESTS PASSED' -ForegroundColor Green; exit 0 }
else { Write-Host ("FAILED: " + ($fails -join '; ')) -ForegroundColor Red; exit 1 }
