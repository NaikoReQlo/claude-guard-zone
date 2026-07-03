# guard.ps1 - manage the ~/.claude / untrusted-zone write guard. Run from YOUR terminal (NOT via Claude).
# Modes: set | unlock [requestHash] | lock | status. PBKDF2-SHA256 salted hash, no plaintext stored, no external deps.
# unlock writes a SINGLE-USE token bound to the exact pending request:  {"expires": ISO, "requestHash": "<sha256>"}.
# When auto-launched by the guard hook it receives <requestHash>; run manually it reads .guard-pending instead.
param(
  [Parameter(Position=0)][ValidateSet('set','unlock','unlock-gui','lock','status')][string]$Mode='status',
  [Parameter(Position=1)][string]$RequestHash,
  [int]$Minutes=5
)
$guard    = Join-Path $env:USERPROFILE '.claude'
$hashFile = Join-Path $guard '.guard-pass.hash'
$unlock   = Join-Path $guard '.guard-unlock'
$pending  = Join-Path $guard '.guard-pending'
$marker   = Join-Path $guard '.guard-prompt-open'
$ITER     = 600000   # OWASP 2023 floor for PBKDF2-HMAC-SHA256. Old hashes keep their stored .iter and
                     # still validate (Test-* reads .iter from the file); the next 'set' re-hashes at 600k.

function Read-Pass([string]$p) {
    $s = Read-Host -AsSecureString $p
    $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
    try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}
function Derive([string]$pass, [byte[]]$salt) {
    $k = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($pass, $salt, $ITER, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    try { ,$k.GetBytes(32) } finally { $k.Dispose() }
}
# Single password-verification path for every mode (console and GUI).
function Test-Pass([string]$try, $cfg) {
    [Convert]::ToBase64String((Derive $try ([Convert]::FromBase64String([string]$cfg.salt)))) -eq [string]$cfg.hash
}
# Single token-writing path for every mode. Clamps to >=1 minute.
function Write-Token([string]$rh) {
    @{ expires=[datetimeoffset]::Now.AddMinutes([Math]::Max(1,$Minutes)).ToString('o'); requestHash=$rh } |
        ConvertTo-Json -Compress | Out-File -FilePath $unlock -Encoding ascii -NoNewline
}
# Integrity proof for the hash file. $true only if it exists, parses, salt=16B, hash=32B, iter>0,
# and (when -Password given) PBKDF2(Password, stored salt, stored iter) round-trips to the stored hash.
# Never throws: any failure returns $false.
function Test-HashIntegrity([string]$path, [string]$Password) {
    try {
        if (-not (Test-Path -LiteralPath $path)) { return $false }
        $cfg = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
        if (-not $cfg) { return $false }
        $salt = [Convert]::FromBase64String([string]$cfg.salt)
        $hash = [Convert]::FromBase64String([string]$cfg.hash)
        $iter = [int]$cfg.iter
        if ($salt.Length -ne 16 -or $hash.Length -ne 32 -or $iter -le 0) { return $false }
        if ($PSBoundParameters.ContainsKey('Password')) {
            $k = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($Password, $salt, $iter, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
            try { $derived = $k.GetBytes(32) } finally { $k.Dispose() }
            if ([Convert]::ToBase64String($derived) -ne [string]$cfg.hash) { return $false }
        }
        return $true
    } catch { return $false }
}

switch ($Mode) {
  'set' {
    # Re-prompt on a too-short or mismatched password instead of aborting. Enter vacio = cancelar.
    try {
      while ($true) {
        $p1 = Read-Pass 'Nueva contrasena del guard (Enter vacio = cancelar)'
        if ([string]::IsNullOrEmpty($p1)) { Write-Host 'Cancelado: no se cambio nada.' -ForegroundColor Yellow; break }
        # Only a truly empty entry cancels; a whitespace-only (non-empty) entry is rejected, not accepted.
        if ([string]::IsNullOrWhiteSpace($p1)) { Write-Host 'La contrasena no puede ser solo espacios. Intenta de nuevo.' -ForegroundColor Red; continue }
        if ($p1.Length -lt 8) { Write-Host 'Minimo 8 caracteres. Intenta de nuevo.' -ForegroundColor Red; continue }
        if ((Read-Pass 'Repite la contrasena') -ne $p1) { Write-Host 'No coinciden. Intenta de nuevo.' -ForegroundColor Red; continue }
        # Write, then PROVE the file round-trips before declaring success. Retry the write up to 3 times.
        $written = $false
        for ($w = 1; $w -le 3; $w++) {
          $salt = New-Object byte[] 16
          $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
          try { $rng.GetBytes($salt) } finally { $rng.Dispose() }
          @{ salt=[Convert]::ToBase64String($salt); hash=[Convert]::ToBase64String((Derive $p1 $salt)); iter=$ITER } |
            ConvertTo-Json -Compress | Out-File -FilePath $hashFile -Encoding ascii -NoNewline
          if (Test-HashIntegrity $hashFile -Password $p1) { $written = $true; break }
          Write-Host "Verificacion del hash fallo (intento $w/3). Reescribiendo..." -ForegroundColor Yellow
          Remove-Item -LiteralPath $hashFile -Force -ErrorAction SilentlyContinue
        }
        if ($written) {
          Write-Host "Contrasena del guard establecida y verificada ($hashFile)." -ForegroundColor Green
        } else {
          Write-Host 'No se pudo escribir un hash valido tras 3 intentos. El programa NO se detuvo.' -ForegroundColor Red
          Write-Host 'Reintenta:  guard.ps1 set  (revisa permisos de ~/.claude).' -ForegroundColor Yellow
        }
        break
      }
    } catch {
      Write-Host "Error al establecer la contrasena: $($_.Exception.Message)" -ForegroundColor Red
      Write-Host 'El programa NO se detuvo. Reintenta:  guard.ps1 set' -ForegroundColor Yellow
    }
  }
  'unlock' {
    try {
      if (-not (Test-Path $hashFile)) { Write-Host 'No hay contrasena configurada. Ejecuta:  guard.ps1 set' -ForegroundColor Red; return }
      $rh = $RequestHash
      if (-not $rh -and (Test-Path $pending)) {
        try {
          $pd = Get-Content $pending -Raw | ConvertFrom-Json
          if ([datetimeoffset]::Parse([string]$pd.expires) -gt [datetimeoffset]::Now) {
            $rh = [string]$pd.requestHash
            Write-Host "Accion a autorizar: $($pd.toolName) -> $($pd.reason)" -ForegroundColor Cyan
          }
        } catch {}
      }
      if (-not $rh) { Write-Host 'No hay accion pendiente que autorizar (token sin ligar).' -ForegroundColor Red; return }
      $cfg = Get-Content $hashFile -Raw | ConvertFrom-Json
      # Up to 5 attempts instead of aborting on the first wrong password. Enter vacio = cancelar.
      $ok = $false
      for ($i = 1; $i -le 5; $i++) {
        # Progressive backoff (0/0.25/0.5/1/2s) slows scripted brute force against a weak password.
        if ($i -gt 1) { Start-Sleep -Milliseconds ([Math]::Min(2000, 250 * [Math]::Pow(2, $i - 2))) }
        $try = Read-Pass "Contrasena del guard (intento $i/5, Enter vacio = cancelar)"
        if ([string]::IsNullOrEmpty($try)) { Write-Host 'Cancelado.' -ForegroundColor Yellow; break }
        if (Test-Pass $try $cfg) { $ok = $true; break }
        Write-Host 'Contrasena incorrecta. Reintenta.' -ForegroundColor Red
      }
      if (-not $ok) { Write-Host 'No autorizado (no se genero token).' -ForegroundColor Yellow; return }
      Write-Token $rh
      Write-Host "AUTORIZADO: un solo uso, $([Math]::Max(1,$Minutes)) min, ligado a esta accion." -ForegroundColor Green
    } catch {
      Write-Host "Error en unlock: $($_.Exception.Message)" -ForegroundColor Red
    } finally {
      Remove-Item $marker  -Force -ErrorAction SilentlyContinue
      Remove-Item $pending -Force -ErrorAction SilentlyContinue
    }
  }
  'unlock-gui' {
    # Graphical password dialog (no console needed -> reliable in any context). Verifies and writes the
    # single-use token bound to the pending/arg request. Launched hidden by the guard hook.
    try {
      Add-Type -AssemblyName System.Windows.Forms, System.Drawing
      $rh = $RequestHash; $reasonText = 'Escritura en zona protegida (~/.claude)'
      if (Test-Path $pending) { try { $pd = Get-Content $pending -Raw | ConvertFrom-Json; if (-not $rh) { $rh = [string]$pd.requestHash }; if ($pd.reason) { $reasonText = [string]$pd.reason } } catch {} }
      if (-not (Test-Path $hashFile)) { [System.Windows.Forms.MessageBox]::Show('No hay contrasena configurada. Ejecuta guard.ps1 set.','claude-guard-zone') | Out-Null; return }
      if (-not $rh) { [System.Windows.Forms.MessageBox]::Show('No hay accion pendiente que autorizar.','claude-guard-zone') | Out-Null; return }
      $cfg = Get-Content $hashFile -Raw | ConvertFrom-Json

      $form = New-Object System.Windows.Forms.Form
      $form.Text = 'claude-guard-zone'; $form.ClientSize = New-Object System.Drawing.Size(448,196)
      $form.StartPosition = 'CenterScreen'; $form.FormBorderStyle = 'FixedDialog'
      $form.MaximizeBox = $false; $form.MinimizeBox = $false; $form.TopMost = $true
      $form.BackColor = [System.Drawing.Color]::FromArgb(30,41,59)
      $lbl = New-Object System.Windows.Forms.Label
      $lbl.Text = "Autorizar accion protegida:`r`n$reasonText"; $lbl.ForeColor=[System.Drawing.Color]::White
      $lbl.Location = New-Object System.Drawing.Point(16,14); $lbl.Size = New-Object System.Drawing.Size(416,46)
      $pwLbl = New-Object System.Windows.Forms.Label
      $pwLbl.Text='Contrasena del guard:'; $pwLbl.ForeColor=[System.Drawing.Color]::LightGray; $pwLbl.AutoSize=$true
      $pwLbl.Location = New-Object System.Drawing.Point(16,70)
      $tb = New-Object System.Windows.Forms.TextBox
      $tb.UseSystemPasswordChar = $true; $tb.Location = New-Object System.Drawing.Point(16,92); $tb.Size = New-Object System.Drawing.Size(416,24)
      $status = New-Object System.Windows.Forms.Label
      $status.ForeColor=[System.Drawing.Color]::FromArgb(248,113,113); $status.Location=New-Object System.Drawing.Point(16,122); $status.Size=New-Object System.Drawing.Size(416,20)
      $ok = New-Object System.Windows.Forms.Button
      $ok.Text='Autorizar'; $ok.Location=New-Object System.Drawing.Point(252,154); $ok.Size=New-Object System.Drawing.Size(84,30)
      $ok.BackColor=[System.Drawing.Color]::FromArgb(99,102,241); $ok.ForeColor=[System.Drawing.Color]::White; $ok.FlatStyle='Flat'
      $cancel = New-Object System.Windows.Forms.Button
      $cancel.Text='Cancelar'; $cancel.Location=New-Object System.Drawing.Point(344,154); $cancel.Size=New-Object System.Drawing.Size(88,30)
      $cancel.ForeColor=[System.Drawing.Color]::LightGray; $cancel.FlatStyle='Flat'; $cancel.DialogResult=[System.Windows.Forms.DialogResult]::Cancel
      $form.Controls.AddRange(@($lbl,$pwLbl,$tb,$status,$ok,$cancel))
      $form.AcceptButton = $ok; $form.CancelButton = $cancel
      $script:gAuth = $false; $script:gTries = 0
      $ok.Add_Click({
        $script:gTries++
        if (Test-Pass $tb.Text $cfg) { $script:gAuth = $true; $form.Close() }
        else { $status.Text = "Contrasena incorrecta (intento $($script:gTries)/5)."; $tb.Clear(); $tb.Focus(); if ($script:gTries -ge 5) { $form.Close() } }
      })
      $form.Add_Shown({ $form.Activate(); $tb.Focus() })
      [void]$form.ShowDialog()
      if ($script:gAuth) { Write-Token $rh }
    } catch {
      try { [System.Windows.Forms.MessageBox]::Show("Error: $($_.Exception.Message)",'claude-guard-zone') | Out-Null } catch {}
    } finally {
      Remove-Item $marker,$pending -Force -ErrorAction SilentlyContinue
    }
  }
  'lock'   { Remove-Item $unlock,$marker,$pending -Force -ErrorAction SilentlyContinue; Write-Host 'BLOQUEADO.' -ForegroundColor Yellow }
  'status' {
    Write-Host ('Contrasena: ' + $(if (Test-Path $hashFile) { 'configurada' } else { 'NO configurada -> guard.ps1 set' }))
    if (Test-Path $unlock) {
      try { $t = Get-Content $unlock -Raw | ConvertFrom-Json; $e = [datetimeoffset]::Parse([string]$t.expires) } catch { $e = [datetimeoffset]::MinValue }
      if ($e -gt [datetimeoffset]::Now) { Write-Host "Estado: token ACTIVO (vence $($e.ToString('HH:mm:ss')), un solo uso)" -ForegroundColor Green }
      else { Write-Host 'Estado: BLOQUEADO (token expirado)' -ForegroundColor Yellow }
    } else { Write-Host 'Estado: BLOQUEADO' -ForegroundColor Yellow }
  }
}
