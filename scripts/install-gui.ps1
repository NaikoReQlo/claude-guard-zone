# install-gui.ps1 - Modern GUI installer for claude-guard-zone (Windows, WPF, no dependencies).
# Guides a non-technical user: pick a projects folder -> validate it (local, non-cloud, writable) ->
# set the primary guard password -> OPT IN to the second security layer (a low-privilege Windows user with
# its OWN guard + a different password, set up via a UAC prompt) -> run the full install.
# Launched (no console) by the .exe in the repo root. Manual:  powershell -STA -File install-gui.ps1
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms, System.Drawing

$pkgDir = $PSScriptRoot
if (-not $pkgDir) { $pkgDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$claudeDir = Join-Path $env:USERPROFILE '.claude'

# ---------------------------------------------------------------- validation
function Test-ProjectsPath([string]$p) {
    if ([string]::IsNullOrWhiteSpace($p)) { return @{ level='error'; msg='Elige una carpeta.' } }
    if (-not [System.IO.Path]::IsPathRooted($p)) { return @{ level='error'; msg='Debe ser una ruta absoluta (p. ej. C:\ClaudeProjects).' } }
    $full = [System.IO.Path]::GetFullPath($p)
    if ($full.Length -gt 200) { return @{ level='error'; msg='Ruta demasiado larga: elige algo mas corto y cerca de la raiz.' } }
    $low = $full.ToLowerInvariant()
    try { $di = New-Object System.IO.DriveInfo([System.IO.Path]::GetPathRoot($full)) } catch { return @{ level='error'; msg='Unidad no valida.' } }
    if (-not $di.IsReady) { return @{ level='error'; msg='Esa unidad no esta lista.' } }
    if ($di.DriveType -ne [System.IO.DriveType]::Fixed) { return @{ level='error'; msg='Usa una unidad LOCAL fija (no red ni USB extraible).' } }
    foreach ($n in @('\onedrive','\dropbox','\google drive','\googledrive','\box sync','\creative cloud files')) {
        if ($low.Contains($n)) { return @{ level='error'; msg='Carpeta sincronizada en la nube: usa placeholders y rompe el acceso. Elige una carpeta local (p. ej. C:\ClaudeProjects).' } }
    }
    foreach ($v in @($env:OneDrive, $env:OneDriveConsumer, $env:OneDriveCommercial)) {
        if ($v -and $low.StartsWith($v.ToLowerInvariant())) { return @{ level='error'; msg='Esta dentro de OneDrive. Elige una carpeta local fuera de la nube.' } }
    }
    $cur = $full
    while ($cur -and (Test-Path -LiteralPath $cur)) {
        try { if ((((Get-Item -LiteralPath $cur -Force).Attributes) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return @{ level='error'; msg='La ruta atraviesa un enlace/placeholder de nube. Elige una carpeta local normal.' } } } catch {}
        $parent = [System.IO.Path]::GetDirectoryName($cur)
        if (-not $parent -or $parent -eq $cur) { break }
        $cur = $parent
    }
    foreach ($s in @($env:WINDIR, $env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if ($s -and $low.StartsWith($s.ToLowerInvariant())) { return @{ level='error'; msg='No instales dentro de Windows o Program Files.' } }
    }
    try {
        $probeDir = if (Test-Path -LiteralPath $full) { $full } else { [System.IO.Path]::GetDirectoryName($full) }
        if (-not (Test-Path -LiteralPath $probeDir)) { New-Item -ItemType Directory -Force -Path $probeDir | Out-Null }
        $probe = Join-Path $probeDir ('.cgz-' + [guid]::NewGuid().ToString('N').Substring(0,8))
        [System.IO.File]::WriteAllText($probe, 'x'); [System.IO.File]::Delete($probe)
    } catch { return @{ level='error'; msg='No se puede escribir ahi (permisos). Elige otra carpeta.' } }
    if ($di.AvailableFreeSpace -lt 200MB) { return @{ level='warn'; msg='Aviso: queda poco espacio en la unidad (<200 MB).' } }
    if ($env:USERPROFILE -and $low.StartsWith($env:USERPROFILE.ToLowerInvariant())) {
        return @{ level='warn'; msg='Valido, pero esta dentro de tu perfil: la 2a capa (usuario dedicado) no podria acceder. Para aislamiento real usa algo como C:\ClaudeProjects.' }
    }
    return @{ level='ok'; msg='Ubicacion valida: Claude podra trabajar aqui sin errores.' }
}
function Test-FolderName([string]$n) {
    if ([string]::IsNullOrWhiteSpace($n)) { return $false }
    foreach ($c in $n.ToCharArray()) { if ([System.IO.Path]::GetInvalidFileNameChars() -contains $c) { return $false } }
    return $true
}
# Integrity proof for the hash file (la GUI no carga guard.ps1, asi que va inline). $true solo si
# existe, parsea, salt=16B, hash=32B, iter>0, y (con -Password) PBKDF2 round-trips al hash guardado.
# Nunca lanza: cualquier fallo devuelve $false.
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

# ---------------------------------------------------------------- UI
[xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Instalador - claude-guard-zone" Height="600" Width="780"
        WindowStartupLocation="CenterScreen" ResizeMode="NoResize" FontFamily="Segoe UI" Background="#0B1220">
  <Window.Resources>
    <Style x:Key="Primary" TargetType="Button">
      <Setter Property="Foreground" Value="White"/><Setter Property="Background" Value="#6366F1"/>
      <Setter Property="FontSize" Value="14"/><Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Cursor" Value="Hand"/><Setter Property="Padding" Value="22,10"/>
      <Setter Property="Template"><Setter.Value>
        <ControlTemplate TargetType="Button">
          <Border CornerRadius="8" Background="{TemplateBinding Background}" Padding="{TemplateBinding Padding}">
            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/></Border>
        </ControlTemplate></Setter.Value></Setter>
      <Style.Triggers><Trigger Property="IsEnabled" Value="False">
        <Setter Property="Background" Value="#334155"/><Setter Property="Foreground" Value="#64748B"/></Trigger></Style.Triggers>
    </Style>
    <Style x:Key="Ghost" TargetType="Button">
      <Setter Property="Foreground" Value="#CBD5E1"/><Setter Property="Background" Value="Transparent"/>
      <Setter Property="FontSize" Value="14"/><Setter Property="Cursor" Value="Hand"/><Setter Property="Padding" Value="18,10"/>
      <Setter Property="Template"><Setter.Value>
        <ControlTemplate TargetType="Button">
          <Border CornerRadius="8" BorderBrush="#334155" BorderThickness="1" Background="{TemplateBinding Background}" Padding="{TemplateBinding Padding}">
            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/></Border>
        </ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style TargetType="TextBox">
      <Setter Property="Background" Value="#0F172A"/><Setter Property="Foreground" Value="#E2E8F0"/>
      <Setter Property="BorderBrush" Value="#334155"/><Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="10,8"/><Setter Property="FontSize" Value="13"/><Setter Property="CaretBrush" Value="#E2E8F0"/>
    </Style>
    <Style TargetType="PasswordBox">
      <Setter Property="Background" Value="#0F172A"/><Setter Property="Foreground" Value="#E2E8F0"/>
      <Setter Property="BorderBrush" Value="#334155"/><Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="10,8"/><Setter Property="FontSize" Value="13"/><Setter Property="CaretBrush" Value="#E2E8F0"/>
    </Style>
  </Window.Resources>

  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>

    <Border Grid.Row="0" Background="#111827" Padding="26,18">
      <StackPanel>
        <TextBlock Text="claude-guard-zone" Foreground="White" FontSize="22" FontWeight="Bold"/>
        <TextBlock x:Name="HeaderSub" Text="Asistente de instalacion" Foreground="#94A3B8" FontSize="13" Margin="0,3,0,0"/>
      </StackPanel>
    </Border>

    <Border Grid.Row="1" Background="#1E293B" Margin="26,18,26,10" CornerRadius="12" Padding="30">
      <Grid>
        <StackPanel x:Name="Step0">
          <TextBlock Text="Protege tu Claude Code" Foreground="#F1F5F9" FontSize="20" FontWeight="SemiBold"/>
          <TextBlock TextWrapping="Wrap" Foreground="#94A3B8" Margin="0,10,0,18" FontSize="13"
            Text="Este asistente instala una capa de seguridad que evita que skills o agentes no confiables editen tu configuracion o ejecuten comandos sin tu permiso."/>
          <TextBlock Text="- Zona de cuarentena: lo que metas ahi se trata como datos, no como ordenes." Foreground="#CBD5E1" Margin="0,3" FontSize="13"/>
          <TextBlock Text="- Tu carpeta ~/.claude queda de solo lectura para los agentes." Foreground="#CBD5E1" Margin="0,3" FontSize="13"/>
          <TextBlock Text="- Las acciones privilegiadas piden una contrasena que solo tu conoces." Foreground="#CBD5E1" Margin="0,3" FontSize="13"/>
          <TextBlock Text="- Opcional: una segunda cuenta de Windows aislada (proteccion maxima)." Foreground="#CBD5E1" Margin="0,3" FontSize="13"/>
        </StackPanel>

        <StackPanel x:Name="Step1" Visibility="Collapsed">
          <TextBlock Text="Donde guardaras tu carpeta de proyectos" Foreground="#F1F5F9" FontSize="18" FontWeight="SemiBold"/>
          <TextBlock TextWrapping="Wrap" Foreground="#94A3B8" Margin="0,8,0,14" FontSize="12"
            Text="Elige una carpeta LOCAL, fuera de OneDrive y fuera de tu perfil. Recomendado: C:\ClaudeProjects."/>
          <DockPanel LastChildFill="True">
            <Button x:Name="BtnBrowse" DockPanel.Dock="Right" Content="Examinar..." Style="{StaticResource Ghost}" Margin="10,0,0,0"/>
            <TextBox x:Name="PathBox" VerticalContentAlignment="Center"/>
          </DockPanel>
          <TextBlock Text="Nombre de la zona de cuarentena (subcarpeta para lo no confiable)" Foreground="#94A3B8" Margin="0,16,0,4" FontSize="12"/>
          <TextBox x:Name="QuarBox" VerticalContentAlignment="Center"/>
          <Border Background="#0F172A" CornerRadius="8" Padding="12,10" Margin="0,16,0,0">
            <TextBlock x:Name="StatusBox" TextWrapping="Wrap" FontSize="12" Foreground="#94A3B8" Text="Elige una carpeta para validarla."/>
          </Border>
        </StackPanel>

        <StackPanel x:Name="Step2" Visibility="Collapsed">
          <TextBlock Text="Crea la contrasena del guard" Foreground="#F1F5F9" FontSize="18" FontWeight="SemiBold"/>
          <TextBlock TextWrapping="Wrap" Foreground="#94A3B8" Margin="0,8,0,14" FontSize="12"
            Text="La usaras para autorizar acciones privilegiadas. Se guarda solo un hash (PBKDF2-SHA256), nunca el texto. Minimo 8 caracteres."/>
          <TextBlock Text="Contrasena" Foreground="#94A3B8" Margin="0,4,0,4" FontSize="12"/>
          <PasswordBox x:Name="PwBox"/>
          <TextBlock Text="Repite la contrasena" Foreground="#94A3B8" Margin="0,12,0,4" FontSize="12"/>
          <PasswordBox x:Name="PwBox2"/>
          <TextBlock x:Name="PwStatus" Foreground="#94A3B8" Margin="0,12,0,0" FontSize="12" Text="Minimo 8 caracteres."/>
        </StackPanel>

        <StackPanel x:Name="Step3" Visibility="Collapsed">
          <TextBlock Text="Maxima proteccion (recomendado)" Foreground="#F1F5F9" FontSize="18" FontWeight="SemiBold"/>
          <TextBlock TextWrapping="Wrap" Foreground="#94A3B8" Margin="0,8,0,12" FontSize="12"
            Text="Crea una cuenta de Windows de baja privilegia para correr Claude. Es la unica barrera REAL del sistema: ni un agente malicioso podria danar tu equipo, y esa cuenta no puede tocar tu ~/.claude."/>
          <CheckBox x:Name="ChkSecond" IsChecked="True" Foreground="#E2E8F0" FontSize="13" FontWeight="SemiBold"
                    Content="Activar la segunda capa de seguridad (recomendado)"/>
          <StackPanel x:Name="SecondPanel" Margin="0,14,0,0">
            <TextBlock TextWrapping="Wrap" Foreground="#94A3B8" FontSize="12" Margin="0,0,0,8"
              Text="Esa cuenta tendra su PROPIO guard, con una contrasena DISTINTA a la principal."/>
            <TextBlock Text="Contrasena del guard de la cuenta secundaria" Foreground="#94A3B8" Margin="0,0,0,4" FontSize="12"/>
            <PasswordBox x:Name="SecPwBox"/>
            <TextBlock Text="Repite la contrasena" Foreground="#94A3B8" Margin="0,10,0,4" FontSize="12"/>
            <PasswordBox x:Name="SecPwBox2"/>
            <TextBlock x:Name="SecStatus" Foreground="#94A3B8" Margin="0,10,0,0" FontSize="12" Text="Minimo 8 caracteres, distinta a la principal."/>
            <TextBlock Foreground="#64748B" Margin="0,8,0,0" FontSize="11" TextWrapping="Wrap"
              Text="Al instalar, Windows pedira permiso de administrador (UAC) para crear la cuenta."/>
          </StackPanel>
          <TextBlock x:Name="SecondOffWarn" Visibility="Collapsed" Foreground="#F59E0B" Margin="0,14,0,0" FontSize="12" TextWrapping="Wrap"
            Text="Sin esta capa dejas tu entorno con una sola barrera (los hooks). No recomendado."/>
        </StackPanel>

        <StackPanel x:Name="Step4" Visibility="Collapsed">
          <TextBlock Text="Instalacion" Foreground="#F1F5F9" FontSize="18" FontWeight="SemiBold"/>
          <TextBlock Text="Pulsa Instalar para aplicar todo." Foreground="#94A3B8" Margin="0,6,0,0" FontSize="12"/>
          <ProgressBar x:Name="Prog" Height="6" Margin="0,12,0,10" Minimum="0" Maximum="100" Value="0" Background="#0F172A" Foreground="#6366F1" BorderThickness="0"/>
          <Border Background="#0F172A" CornerRadius="8" Padding="2">
            <TextBox x:Name="LogBox" Height="220" IsReadOnly="True" BorderThickness="0" Background="Transparent" Foreground="#94F2C9"
                     FontFamily="Consolas" FontSize="12" VerticalScrollBarVisibility="Auto" TextWrapping="Wrap"/>
          </Border>
        </StackPanel>

        <StackPanel x:Name="Step5" Visibility="Collapsed">
          <TextBlock Text="Instalacion completada" Foreground="#22C55E" FontSize="20" FontWeight="SemiBold"/>
          <TextBlock TextWrapping="Wrap" Foreground="#CBD5E1" Margin="0,12,0,6" FontSize="13" x:Name="DoneSummary"/>
          <TextBlock Text="Proximos pasos:" Foreground="#F1F5F9" Margin="0,10,0,4" FontSize="13" FontWeight="SemiBold"/>
          <TextBlock x:Name="DoneSteps" TextWrapping="Wrap" Foreground="#94A3B8" FontSize="12"/>
          <Button x:Name="BtnDedicated" Content="Activar la segunda capa ahora (admin)" Style="{StaticResource Ghost}" HorizontalAlignment="Left" Margin="0,16,0,0" Visibility="Collapsed"/>
        </StackPanel>
      </Grid>
    </Border>

    <Grid Grid.Row="2" Margin="26,0,26,16">
      <TextBlock x:Name="StepLabel" Foreground="#64748B" VerticalAlignment="Center" FontSize="12"/>
      <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
        <Button x:Name="BtnBack" Content="Atras" Style="{StaticResource Ghost}" Margin="0,0,10,0"/>
        <Button x:Name="BtnNext" Content="Comenzar" Style="{StaticResource Primary}"/>
      </StackPanel>
    </Grid>
  </Grid>
</Window>
"@

$reader = New-Object System.Xml.XmlNodeReader $xaml
$win = [Windows.Markup.XamlReader]::Load($reader)
foreach ($n in 'HeaderSub','Step0','Step1','Step2','Step3','Step4','Step5','PathBox','QuarBox','BtnBrowse','StatusBox','PwBox','PwBox2','PwStatus','ChkSecond','SecondPanel','SecPwBox','SecPwBox2','SecStatus','SecondOffWarn','Prog','LogBox','DoneSummary','DoneSteps','BtnDedicated','StepLabel','BtnBack','BtnNext') {
    Set-Variable -Name $n -Value $win.FindName($n)
}

$PathBox.Text = 'C:\ClaudeProjects'
$QuarBox.Text = 'zona-no-confiable'
$script:step = 0
$script:steps = @($Step0, $Step1, $Step2, $Step3, $Step4, $Step5)
$script:headers = @('Asistente de instalacion','Paso 1: carpeta de proyectos','Paso 2: contrasena','Paso 3: maxima proteccion','Paso 4: instalacion','Listo')
$script:secOk = $false
$script:secEnabled = $true
$script:secWinPw = $null

function Set-Status($ctrl, $level, $msg) {
    $hex = switch ($level) { 'ok' {'#22C55E'} 'warn' {'#F59E0B'} 'error' {'#EF4444'} default {'#94A3B8'} }
    $ctrl.Foreground = New-Object System.Windows.Media.SolidColorBrush ([System.Windows.Media.ColorConverter]::ConvertFromString($hex))
    $ctrl.Text = $msg
}
function Update-PathValidation {
    $r = Test-ProjectsPath $PathBox.Text
    if ($r.level -ne 'error' -and -not (Test-FolderName $QuarBox.Text)) { $r = @{ level='error'; msg='Nombre de cuarentena invalido (sin / \ : * ? etc.).' } }
    Set-Status $StatusBox $r.level $r.msg
    $script:pathOk = ($r.level -ne 'error')
    if ($script:step -eq 1) { $BtnNext.IsEnabled = $script:pathOk }
}
function Update-PwValidation {
    $a = $PwBox.Password; $b = $PwBox2.Password
    if ($a.Length -lt 8) { Set-Status $PwStatus 'warn' 'Minimo 8 caracteres.'; $script:pwOk = $false }
    elseif ($a -ne $b)   { Set-Status $PwStatus 'error' 'Las contrasenas no coinciden.'; $script:pwOk = $false }
    else                 { Set-Status $PwStatus 'ok' 'Contrasena valida.'; $script:pwOk = $true }
    if ($script:step -eq 2) { $BtnNext.IsEnabled = $script:pwOk }
}
function Update-SecondValidation {
    if (-not $ChkSecond.IsChecked) { $script:secEnabled = $false; if ($script:step -eq 3) { $BtnNext.IsEnabled = $true }; return }
    $script:secEnabled = $true
    $a = $SecPwBox.Password; $b = $SecPwBox2.Password
    $ok = $false
    if ($a.Length -lt 8) { Set-Status $SecStatus 'warn' 'Minimo 8 caracteres.' }
    elseif ($a -ne $b)   { Set-Status $SecStatus 'error' 'Las contrasenas no coinciden.' }
    elseif ($a -eq $PwBox.Password) { Set-Status $SecStatus 'error' 'Debe ser DISTINTA a la principal.' }
    else { Set-Status $SecStatus 'ok' 'Contrasena valida.'; $ok = $true }
    if ($script:step -eq 3) { $BtnNext.IsEnabled = $ok }
}
function Log([string]$m) { $LogBox.AppendText($m + "`r`n"); $LogBox.ScrollToEnd(); [System.Windows.Forms.Application]::DoEvents() }

function Show-Step([int]$i) {
    $script:step = $i
    for ($k = 0; $k -lt $script:steps.Count; $k++) { $script:steps[$k].Visibility = if ($k -eq $i) { 'Visible' } else { 'Collapsed' } }
    $HeaderSub.Text = $script:headers[$i]
    $StepLabel.Text = "Paso $($i + 1) de 6"
    $BtnBack.Visibility = if ($i -ge 1 -and $i -le 3) { 'Visible' } else { 'Hidden' }
    switch ($i) {
        0 { $BtnNext.Content = 'Comenzar';  $BtnNext.IsEnabled = $true }
        1 { $BtnNext.Content = 'Siguiente'; Update-PathValidation }
        2 { $BtnNext.Content = 'Siguiente'; Update-PwValidation }
        3 { $BtnNext.Content = 'Siguiente'; Update-SecondValidation }
        4 { $BtnNext.Content = 'Instalar';  $BtnNext.IsEnabled = $true }
        5 { $BtnNext.Content = 'Finalizar'; $BtnNext.IsEnabled = $true }
    }
}

function Invoke-SecondLayer([string]$root, [string]$quar) {
    Log ''; Log 'Segunda capa: solicitando permiso de administrador (UAC)...'
    $secrets = Join-Path $env:TEMP ('cgz-sec-' + [guid]::NewGuid().ToString('N') + '.json')
    $result  = Join-Path $env:TEMP ('cgz-res-' + [guid]::NewGuid().ToString('N') + '.json')
    @{ guardPassword = $SecPwBox.Password } | ConvertTo-Json | Out-File -LiteralPath $secrets -Encoding utf8
    try { & icacls $secrets /inheritance:r /grant:r ("{0}:F" -f $env:USERNAME) | Out-Null } catch {}
    $setup = Join-Path $pkgDir 'setup-dedicated-user.ps1'
    $a = @('-NoProfile','-ExecutionPolicy','Bypass','-File', $setup,
           '-UserName','claude-runner','-SharedProjectsDir', $root, '-ProjectsRoot', $root,
           '-Quarantine', $quar, '-PackageDir', $pkgDir, '-SecretsFile', $secrets, '-ResultFile', $result, '-ProvisionGuard')
    try {
        Start-Process powershell -Verb RunAs -ArgumentList $a -Wait | Out-Null
        if (Test-Path -LiteralPath $result) {
            $r = Get-Content -LiteralPath $result -Raw | ConvertFrom-Json
            $script:secWinPw = [string]$r.winPassword; $script:secOk = [bool]$r.ok
            try { [System.IO.File]::Delete($result) } catch {}
            Log "  ok  segunda capa instalada (usuario: $($r.userName))"
        } else { Log '  !!  no se recibio resultado (UAC cancelado?)'; $script:secOk = $false }
    } catch { Log "  !!  segunda capa no aplicada: $($_.Exception.Message)"; $script:secOk = $false }
    finally { if (Test-Path -LiteralPath $secrets) { try { [System.IO.File]::Delete($secrets) } catch {} } }
    return $script:secOk
}

function Set-DoneScreen([string]$root, [string]$quar) {
    $DoneSummary.Text = "Tus proyectos: $root   -   Cuarentena: $quar"
    $lines = @(
        "1. Reinicia Claude Code y abrelo DESDE $root para que apliquen las zonas.",
        "2. El guard se activa al iniciar la nueva sesion (hooks ya registrados).",
        "3. Cuando una accion pida permiso, se abrira una terminal: escribe tu contrasena."
    )
    if ($script:secOk) {
        $lines += "4. Segunda capa LISTA. Usuario 'claude-runner' con su propio guard."
        if ($script:secWinPw) { $lines += "   Contrasena de Windows de esa cuenta (GUARDALA): $script:secWinPw" }
        $lines += "   Corre Claude aislado:  runas /user:claude-runner ""powershell -NoProfile"""
        $BtnDedicated.Visibility = 'Collapsed'
    } else {
        $lines += "4. Segunda capa NO activada. Puedes activarla con el boton de abajo."
        $BtnDedicated.Visibility = if ($script:secEnabled) { 'Visible' } else { 'Collapsed' }
    }
    $DoneSteps.Text = ($lines -join [Environment]::NewLine)
}

# Final verification: escribe un checklist en el log. Devuelve $true solo si los items CRITICOS
# (b hooks, c settings.json, d guard-config.json, e hash) pasan. (a) es informativo.
function Invoke-FinalVerification([string]$root, [string]$quar) {
    Log ''; Log '---- Verificacion final ----'
    $check = { param($label, $ok)
        if ($ok) { Log "  ok    $label" } else { Log "  FAIL  $label" }
        return [bool]$ok
    }
    $hooksDir = Join-Path $claudeDir 'hooks'
    $settingsPath = Join-Path $claudeDir 'settings.json'
    $configPath = Join-Path $claudeDir 'guard-config.json'
    $hashPath = Join-Path $claudeDir '.guard-pass.hash'

    # (a) carpetas de proyectos + cuarentena (informativo)
    $foldersOk = (Test-Path -LiteralPath $root) -and (Test-Path -LiteralPath $quar)
    [void](& $check 'carpetas de proyectos y cuarentena existen' $foldersOk)

    # (b) hooks presentes (CRITICO)
    $hooksOk = (Test-Path -LiteralPath (Join-Path $hooksDir 'guard-zone.ps1')) -and (Test-Path -LiteralPath (Join-Path $hooksDir 'trust-check.ps1'))
    [void](& $check 'hooks guard-zone.ps1 y trust-check.ps1' $hooksOk)

    # (c) settings.json parsea y tiene PreToolUse + SessionStart con los scripts del guard (CRITICO)
    $settingsOk = $false
    try {
        if (Test-Path -LiteralPath $settingsPath) {
            $sj = Get-Content -LiteralPath $settingsPath -Raw | ConvertFrom-Json
            $blob = ($sj | ConvertTo-Json -Depth 20)
            $settingsOk = [bool]($sj.hooks.PreToolUse) -and [bool]($sj.hooks.SessionStart) -and `
                          ($blob -match 'guard-zone\.ps1') -and ($blob -match 'trust-check\.ps1')
        }
    } catch { $settingsOk = $false }
    [void](& $check 'settings.json valido con PreToolUse + SessionStart del guard' ([bool]$settingsOk))

    # (d) guard-config.json valido con projectsRoot + quarantine no vacios (CRITICO)
    $configOk = $false
    try {
        if (Test-Path -LiteralPath $configPath) {
            $gc = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
            $configOk = -not [string]::IsNullOrWhiteSpace([string]$gc.projectsRoot) -and `
                        -not [string]::IsNullOrWhiteSpace([string]$gc.quarantine)
        }
    } catch { $configOk = $false }
    [void](& $check 'guard-config.json valido con projectsRoot + quarantine' $configOk)

    # (e) integridad de .guard-pass.hash (CRITICO)
    $hashOk = Test-HashIntegrity $hashPath
    [void](& $check '.guard-pass.hash integro (salt 16B / hash 32B / iter>0)' $hashOk)

    $critical = ($hooksOk -and [bool]$settingsOk -and $configOk -and $hashOk)
    if ($critical) { Log '  -> verificacion CRITICA: OK' } else { Log '  -> verificacion CRITICA: FALLO (revisa los FAIL de arriba)' }
    return $critical
}

function Invoke-Install {
    $BtnNext.IsEnabled = $false; $BtnBack.Visibility = 'Hidden'
    try {
        $root = [System.IO.Path]::GetFullPath($PathBox.Text)
        $quar = Join-Path $root $QuarBox.Text
        $script:installedRoot = $root; $script:installedQuar = $quar
        Log 'Creando carpetas...'; $Prog.Value = 10
        New-Item -ItemType Directory -Force -Path $root | Out-Null
        New-Item -ItemType Directory -Force -Path $quar | Out-Null
        Log "  ok  $root"; Log "  ok  $quar (cuarentena)"; $Prog.Value = 30

        Log 'Copiando scripts y fusionando hooks (install.ps1)...'; $Prog.Value = 45
        $out = & (Join-Path $pkgDir 'install.ps1') -ProjectsRoot $root -Quarantine $quar *>&1 | Out-String
        foreach ($line in ($out -split "`r?`n")) { if ($line.Trim()) { Log "  $($line.Trim())" } }
        $Prog.Value = 65

        Log 'Guardando la contrasena (PBKDF2-SHA256)...'; $Prog.Value = 75
        if (-not (Test-Path -LiteralPath $claudeDir)) { New-Item -ItemType Directory -Force -Path $claudeDir | Out-Null }
        $salt = New-Object byte[] 16
        $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
        try { $rng.GetBytes($salt) } finally { $rng.Dispose() }
        $kdf = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($PwBox.Password, $salt, 210000, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
        try { $hash = $kdf.GetBytes(32) } finally { $kdf.Dispose() }
        $hashFile = Join-Path $claudeDir '.guard-pass.hash'
        @{ salt=[Convert]::ToBase64String($salt); hash=[Convert]::ToBase64String($hash); iter=210000 } |
            ConvertTo-Json -Compress | Out-File -FilePath $hashFile -Encoding ascii -NoNewline
        # Prueba de round-trip: si el hash no verifica, NO avanzamos a "completada".
        if (-not (Test-HashIntegrity $hashFile -Password $PwBox.Password)) {
            Log '  FAIL  el hash de la contrasena no verifico (archivo corrupto o no escrito).'
            Log '        Borrando el hash invalido. Pulsa Reintentar para repetir la instalacion.'
            try { [System.IO.File]::Delete($hashFile) } catch {}
            $BtnNext.Content = 'Reintentar'; $BtnNext.IsEnabled = $true; $BtnBack.Visibility = 'Visible'
            return
        }
        Log '  ok  contrasena principal guardada y verificada (solo el hash)'; $Prog.Value = 85

        if ($ChkSecond.IsChecked) { Invoke-SecondLayer $root $quar | Out-Null }
        else { Log 'Segunda capa: omitida por eleccion del usuario.'; $script:secOk = $false }
        $Prog.Value = 100; Log 'Instalacion aplicada. Verificando...'

        # Verificacion final: solo avanzamos a "completada" si los items CRITICOS pasan.
        if (-not (Invoke-FinalVerification $root $quar)) {
            Log ''; Log 'No se puede declarar exito: faltan componentes criticos (ver FAIL).'
            $BtnNext.Content = 'Reintentar'; $BtnNext.IsEnabled = $true; $BtnBack.Visibility = 'Visible'
            return
        }
        Log 'Instalacion completada y verificada.'
        Set-DoneScreen $root $quar
        Show-Step 5
    } catch {
        Log ''; Log "ERROR no controlado: $($_.Exception.Message)"
        Log 'La ventana sigue abierta. Pulsa Reintentar para volver a intentarlo.'
        $BtnNext.Content = 'Reintentar'; $BtnNext.IsEnabled = $true; $BtnBack.Visibility = 'Visible'
    }
}

$BtnBrowse.Add_Click({
    $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
    $dlg.Description = 'Elige donde guardar tu carpeta de proyectos'
    try { $dlg.UseDescriptionForTitle = $true } catch {}
    if (Test-Path -LiteralPath $PathBox.Text) { $dlg.SelectedPath = $PathBox.Text }
    if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $PathBox.Text = $dlg.SelectedPath }
})
$PathBox.Add_TextChanged({ if ($script:step -eq 1) { Update-PathValidation } })
$QuarBox.Add_TextChanged({ if ($script:step -eq 1) { Update-PathValidation } })
$PwBox.Add_PasswordChanged({ if ($script:step -eq 2) { Update-PwValidation } })
$PwBox2.Add_PasswordChanged({ if ($script:step -eq 2) { Update-PwValidation } })
$ChkSecond.Add_Checked({ $SecondPanel.Visibility = 'Visible'; $SecondOffWarn.Visibility = 'Collapsed'; Update-SecondValidation })
$ChkSecond.Add_Unchecked({ $SecondPanel.Visibility = 'Collapsed'; $SecondOffWarn.Visibility = 'Visible'; Update-SecondValidation })
$SecPwBox.Add_PasswordChanged({ if ($script:step -eq 3) { Update-SecondValidation } })
$SecPwBox2.Add_PasswordChanged({ if ($script:step -eq 3) { Update-SecondValidation } })
$BtnBack.Add_Click({ if ($script:step -gt 0) { Show-Step ($script:step - 1) } })
$BtnNext.Add_Click({
    switch ($script:step) {
        0 { Show-Step 1 }
        1 { if ($script:pathOk) { Show-Step 2 } }
        2 { if ($script:pwOk)   { Show-Step 3 } }
        3 { Show-Step 4 }
        4 { Invoke-Install }
        5 { $win.Close() }
    }
})
$BtnDedicated.Add_Click({
    Invoke-SecondLayer $script:installedRoot $script:installedQuar | Out-Null
    Set-DoneScreen $script:installedRoot $script:installedQuar
    [System.Windows.Forms.MessageBox]::Show($(if ($script:secOk) { 'Segunda capa activada.' } else { 'No se pudo activar (UAC cancelado u error).' }), 'claude-guard-zone') | Out-Null
})

Show-Step 0
$win.ShowDialog() | Out-Null
