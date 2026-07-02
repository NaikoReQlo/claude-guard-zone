# setup-dedicated-user.ps1 - OPTIONAL real-isolation (second security layer) for claude-guard-zone.
#
# WHY: under a SINGLE Windows account the agent and the human share one security token, so NTFS ACLs
# cannot tell them apart -- the guard hooks are a soft control. Running Claude as a SEPARATE low-privilege
# user is the only OS-enforced boundary: it cannot brick the system and is DENIED write into your ~/.claude.
#
# WHAT IT DOES (only when run elevated / admin):
#   1. Creates a low-privilege local user (default: claude-runner), member of Users, NOT Administrators.
#   2. ACLs YOUR ~/.claude: grants that user (RX), denies (W); you keep ownership + Full.
#   3. Grants that user (M) on the shared projects dir so it can actually work there.
#   4. (ProvisionGuard) Installs a SECOND, independent guard inside the new user's own profile, with its
#      OWN password -> if that account is ever used, its Claude is protected too. No security layer removed.
#
# Run elevated. Secrets (the second-account guard password) are read from -SecretsFile (a temp JSON the GUI
# writes, locked to your user) and the file is deleted after reading. The generated Windows logon password is
# returned via -ResultFile for the installer to show you once.
[CmdletBinding()]
param(
    [ValidatePattern('^[A-Za-z0-9._\-]{1,20}$')]
    [string]$UserName = 'claude-runner',
    [string]$SharedProjectsDir,
    [string]$ProjectsRoot,
    [string]$Quarantine,
    [string]$PackageDir,         # the claude-guard-zone 'scripts' folder (source of guard.ps1 + hooks)
    [string]$SecretsFile,        # temp JSON { guardPassword } - consumed and deleted
    [string]$ResultFile,         # temp JSON written back { userName, winPassword, profileClaude, ok }
    [switch]$ProvisionGuard      # also install a guard inside the new user's profile
)

$ErrorActionPreference = 'Stop'
$claudeDir = Join-Path $env:USERPROFILE '.claude'

function Write-Step([string]$m) { Write-Host "[dedicated-user] $m" -ForegroundColor Cyan }
function Write-Ok([string]$m)   { Write-Host "  ok  $m" -ForegroundColor Green }
function Write-Warn2([string]$m){ Write-Host "  !!  $m" -ForegroundColor Yellow }

# --- Elevation gate -------------------------------------------------------------------------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
if (-not $isAdmin) {
    Write-Host ''
    Write-Host 'Este paso requiere privilegios de ADMINISTRADOR y NO se ha hecho ningun cambio.' -ForegroundColor Red
    Write-Host 'Reabrelo elevado:' -ForegroundColor Yellow
    Write-Host ('  Start-Process powershell -Verb RunAs -ArgumentList ''-NoProfile'',''-ExecutionPolicy'',''Bypass'',''-File'',''{0}''' -f $PSCommandPath) -ForegroundColor White
    exit 1
}
if (-not (Test-Path -LiteralPath $claudeDir)) { throw "No existe $claudeDir. Ejecuta el instalador principal antes de aislar." }
$currentUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name

# --- read secrets (second-account guard password) -------------------------------------------
$secGuardPw = $null
if ($SecretsFile -and (Test-Path -LiteralPath $SecretsFile)) {
    try { $secGuardPw = [string]((Get-Content -LiteralPath $SecretsFile -Raw) | ConvertFrom-Json).guardPassword } catch {}
    try { [System.IO.File]::Delete($SecretsFile) } catch {}
}

# --- random strong Windows logon password (CSPRNG) ------------------------------------------
function New-StrongPassword {
    $bytes = New-Object byte[] 18
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return ([Convert]::ToBase64String($bytes) -replace '[+/=]', 'x') + '!aA9'
}

# --- 1. Create the low-privilege local user (known password so runas works) -----------------
Write-Step "Usuario local de baja privilegios: $UserName"
$winPw = $null
$exists = $false
try { if (Get-Command Get-LocalUser -EA SilentlyContinue) { $exists = [bool](Get-LocalUser -Name $UserName -EA SilentlyContinue) } else { & net user $UserName 2>$null | Out-Null; $exists = ($LASTEXITCODE -eq 0) } } catch { $exists = $false }
if ($exists) {
    Write-Ok "el usuario '$UserName' ya existe; reasignando contrasena conocida"
    $winPw = New-StrongPassword
    if (Get-Command Set-LocalUser -EA SilentlyContinue) { Set-LocalUser -Name $UserName -Password (ConvertTo-SecureString $winPw -AsPlainText -Force) }
    else { & net user $UserName $winPw | Out-Null }
} else {
    $winPw = New-StrongPassword
    if (Get-Command New-LocalUser -EA SilentlyContinue) {
        New-LocalUser -Name $UserName -Password (ConvertTo-SecureString $winPw -AsPlainText -Force) -FullName 'Claude Code Runner' `
            -Description 'Cuenta de baja privilegia (claude-guard-zone)' -PasswordNeverExpires:$true | Out-Null
    } else { & net user $UserName $winPw /add /active:yes /comment:"Claude Code Runner" | Out-Null; if ($LASTEXITCODE -ne 0) { throw "net user fallo ($LASTEXITCODE)" } }
    Write-Ok "creado '$UserName' con contrasena de Windows conocida"
}

# --- 1b. Restricted privileges (Users yes, Administrators no), via well-known SIDs -----------
$usersGrp = (Get-LocalGroup -SID 'S-1-5-32-545' -EA SilentlyContinue).Name
$adminGrp = (Get-LocalGroup -SID 'S-1-5-32-544' -EA SilentlyContinue).Name
if ($usersGrp) { try { Add-LocalGroupMember -Group $usersGrp -Member $UserName -EA SilentlyContinue } catch {} }
if ($adminGrp) { try { Remove-LocalGroupMember -Group $adminGrp -Member $UserName -EA SilentlyContinue } catch {} }
Write-Ok "$UserName en '$usersGrp', fuera de '$adminGrp'"

# --- 2 + 3. ACLs on YOUR ~/.claude: grant RX, deny W ----------------------------------------
Write-Step "ACL en $claudeDir"
& icacls "$claudeDir" /grant "${UserName}:(OI)(CI)(RX)" /T /C | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls /grant fallo ($LASTEXITCODE)" }
& icacls "$claudeDir" /deny  "${UserName}:(OI)(CI)(W)" /T /C | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls /deny fallo ($LASTEXITCODE)" }
Write-Ok "concedido RX y denegada W a $UserName; $currentUser conserva propiedad + Full"

# --- 3b. Shared projects dir grant ----------------------------------------------------------
if ($SharedProjectsDir -and (Test-Path -LiteralPath $SharedProjectsDir)) {
    & icacls "$SharedProjectsDir" /grant "${UserName}:(OI)(CI)(M)" /T /C | Out-Null
    if ($LASTEXITCODE -eq 0) { Write-Ok "concedido M a $UserName en $SharedProjectsDir" } else { Write-Warn2 "icacls dir compartido fallo ($LASTEXITCODE)" }
}

# --- 4. Provision a SECOND guard inside the new user's own profile --------------------------
$secProfileClaude = $null
if ($ProvisionGuard) {
    Write-Step "Instalando un guard independiente en el perfil de $UserName"
    if (-not $PackageDir -or -not (Test-Path -LiteralPath (Join-Path $PackageDir 'guard.ps1'))) { throw "PackageDir invalido (falta guard.ps1): $PackageDir" }
    if (-not $secGuardPw -or $secGuardPw.Length -lt 8) { throw 'Falta la contrasena del guard secundario (>=8). No se recibio por SecretsFile.' }

    $sid = (New-Object System.Security.Principal.NTAccount($UserName)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    if (-not ([System.Management.Automation.PSTypeName]'CgzProfile').Type) {
        Add-Type -Namespace '' -Name 'CgzProfile' -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("userenv.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode, SetLastError=true)]
private static extern int CreateProfile(string pszUserSid, string pszUserName, System.Text.StringBuilder pszProfilePath, uint cchProfilePath);
public static string Create(string sid, string user) {
  var sb = new System.Text.StringBuilder(300);
  int hr = CreateProfile(sid, user, sb, (uint)sb.Capacity);
  if (hr == 0) return sb.ToString();
  if ((uint)hr == 0x800700B7) return null; // already exists
  throw new System.ComponentModel.Win32Exception(hr);
}
'@
    }
    $profilePath = $null
    try { $profilePath = [CgzProfile]::Create($sid, $UserName) } catch { Write-Warn2 "CreateProfile: $($_.Exception.Message)" }
    if (-not $profilePath) {
        $rp = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" -EA SilentlyContinue).ProfileImagePath
        $profilePath = if ($rp) { $rp } else { Join-Path $env:SystemDrive ("Users\" + $UserName) }
    }
    $secProfileClaude = Join-Path $profilePath '.claude'
    $secHooks = Join-Path $secProfileClaude 'hooks'
    New-Item -ItemType Directory -Force -Path $secHooks | Out-Null

    Copy-Item (Join-Path $PackageDir 'guard.ps1')              (Join-Path $secProfileClaude 'guard.ps1') -Force
    Copy-Item (Join-Path $PackageDir 'hooks\guard-zone.ps1')   (Join-Path $secHooks 'guard-zone.ps1') -Force
    Copy-Item (Join-Path $PackageDir 'hooks\trust-check.ps1')  (Join-Path $secHooks 'trust-check.ps1') -Force
    @{ projectsRoot = $ProjectsRoot; quarantine = $Quarantine } | ConvertTo-Json | Out-File (Join-Path $secProfileClaude 'guard-config.json') -Encoding utf8

    $salt = New-Object byte[] 16
    $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    try { $rng.GetBytes($salt) } finally { $rng.Dispose() }
    $kdf = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($secGuardPw, $salt, 210000, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    try { $hash = $kdf.GetBytes(32) } finally { $kdf.Dispose() }
    @{ salt=[Convert]::ToBase64String($salt); hash=[Convert]::ToBase64String($hash); iter=210000 } |
        ConvertTo-Json -Compress | Out-File (Join-Path $secProfileClaude '.guard-pass.hash') -Encoding ascii -NoNewline

    $tc = Join-Path $secHooks 'trust-check.ps1'; $gz = Join-Path $secHooks 'guard-zone.ps1'
    [ordered]@{ hooks = [ordered]@{
        SessionStart = @( [ordered]@{ hooks = @( [ordered]@{ type='command'; command='powershell'; args=@('-NoProfile','-ExecutionPolicy','Bypass','-File',$tc); statusMessage='Verificando zonas de confianza' } ) } )
        PreToolUse   = @( [ordered]@{ matcher='Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell|Agent|Task|SendMessage'; hooks = @( [ordered]@{ type='command'; command='powershell'; args=@('-NoProfile','-ExecutionPolicy','Bypass','-File',$gz); statusMessage='Guard de zona protegida' } ) } )
    } } | ConvertTo-Json -Depth 10 | Out-File (Join-Path $secProfileClaude 'settings.json') -Encoding utf8

    & icacls "$secProfileClaude" /grant "${UserName}:(OI)(CI)F" /T /C | Out-Null
    $secGuardPw = $null
    Write-Ok "guard instalado en $secProfileClaude con su PROPIA contrasena"
}

# --- 5. Return generated Windows password to the installer -----------------------------------
if ($ResultFile) {
    @{ userName=$UserName; winPassword=$winPw; profileClaude=$secProfileClaude; ok=$true } | ConvertTo-Json | Out-File -LiteralPath $ResultFile -Encoding utf8
}

Write-Host ''
Write-Host '======================================================================' -ForegroundColor Magenta
Write-Host ' Segunda capa aplicada.' -ForegroundColor Magenta
Write-Host '======================================================================' -ForegroundColor Magenta
Write-Host (" Usuario: {0}" -f $UserName)
if ($winPw) { Write-Host (" Contrasena de Windows (guardala): {0}" -f $winPw) -ForegroundColor White }
Write-Host "  Lanza Claude como ese usuario:  runas /user:$UserName `"powershell -NoProfile`""
Write-Host "  DESHACER:  icacls `"$claudeDir`" /reset /T /C   y   Remove-LocalUser $UserName" -ForegroundColor Yellow
