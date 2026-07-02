# build-uninstaller.ps1 - compile Uninstaller.cs into the root-level executable "Desinstalar claude-guard-zone.exe".
# Uses the C# compiler bundled with the .NET Framework (no install needed). Re-run after editing Uninstaller.cs.
$ErrorActionPreference = 'Stop'

$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)   # scripts\launcher -> scripts -> repo root
$src  = Join-Path $PSScriptRoot 'Uninstaller.cs'
$out  = Join-Path $repo 'Desinstalar claude-guard-zone.exe'

$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $csc)) { $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe' }
if (-not (Test-Path -LiteralPath $csc)) { throw "No se encontro csc.exe del .NET Framework. Instala .NET Framework 4.x." }

& $csc /nologo /target:winexe "/out:$out" /reference:System.dll /reference:System.Windows.Forms.dll $src
if ($LASTEXITCODE -ne 0) { throw "csc fallo (codigo $LASTEXITCODE)." }
Write-Host "OK -> $out" -ForegroundColor Green
