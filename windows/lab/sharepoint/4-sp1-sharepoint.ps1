# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
<#
.SYNOPSIS
  Schritt 4 – auf sp1 ausführen, angemeldet als <DOMÄNE>\sp-setup, in Windows PowerShell (nicht pwsh 7).
  SharePoint Server Subscription Edition installieren, Farm mit einem Server anlegen, Webanwendung
  "intranet" mit Teamwebsite.

.DESCRIPTION
  Mehrfach ausführbar; erledigte Abschnitte werden übersprungen. Verlangt der Prerequisite Installer
  einen Neustart, bricht das Skript ab: neu starten, wieder anmelden, Skript erneut starten.

  Medien: SharePoint Server Subscription Edition aus dem Microsoft Download Center (ISO, Testversion
  180 Tage; den Testschlüssel nennt die Download-Seite). ISO einbinden.

  Abgefragt werden: Produktschlüssel, Passwort von sp-farm, Passwort von sp-webapp, Farm-Passphrase
  (wird für weitere Server der Farm gebraucht – aufschreiben).

.EXAMPLE
  .\4-sp1-sharepoint.ps1 -SpMedia F:\
#>
#Requires -RunAsAdministrator
#Requires -PSEdition Desktop
param(
  [Parameter(Mandatory)][string]$SpMedia,
  [string]$ProductKey,
  [string]$WebAppHost = "intranet",
  [int]$CentralAdminPort = 9999
)
$ErrorActionPreference = "Stop"
function Die($m) { Write-Host "  ✘ $m" -ForegroundColor Red; exit 1 }
function Ok($m) { Write-Host "  ✔ $m" }
function Step($m) { Write-Host "`n▶ $m" -ForegroundColor Cyan }

$nb = $env:USERDOMAIN
$fqdn = (Get-CimInstance Win32_ComputerSystem).Domain
if ($nb -eq $env:COMPUTERNAME) { Die "als Domänenkonto anmelden (empfohlen: $nb\sp-setup)" }
$me = "$nb\$env:USERNAME"
if ($env:USERNAME -ne "sp-setup") { Write-Host "  ! angemeldet als $me, empfohlen ist $nb\sp-setup" -ForegroundColor Yellow }
$state = Join-Path $env:ProgramData "keyleash-lab"
New-Item -ItemType Directory -Force $state | Out-Null
$bin = Join-Path $env:CommonProgramFiles "Microsoft Shared\Web Server Extensions\16\BIN"

# ------------------------------------------------------------ Voraussetzungen ---
Step "Voraussetzungen (IIS, .NET, VC++)"
if (Test-Path "$state\prereq.ok") { Ok "schon erledigt" }
else {
  $pre = Join-Path $SpMedia "prerequisiteinstaller.exe"
  if (-not (Test-Path $pre)) { Die "prerequisiteinstaller.exe nicht gefunden unter $SpMedia" }
  Write-Host "  · läuft (lädt Komponenten aus dem Internet, 5–15 Minuten) …"
  $p = Start-Process $pre -ArgumentList "/unattended" -Wait -PassThru
  switch ($p.ExitCode) {
    0       { New-Item "$state\prereq.ok" -ItemType File | Out-Null; Ok "installiert" }
    { $_ -in 1001, 3010 } { Write-Host "  ! Neustart nötig. Neu starten, als $me anmelden und dieses Skript erneut starten." -ForegroundColor Yellow; exit 3010 }
    default { Die "Exitcode $($p.ExitCode). Protokoll: $env:TEMP\prerequisiteinstaller.*.log" }
  }
}

# ------------------------------------------------------------ Programmdateien ---
Step "SharePoint-Programmdateien"
if (Test-Path (Join-Path $bin "psconfig.exe")) { Ok "schon installiert" }
else {
  if (-not $ProductKey) { $ProductKey = Read-Host "Produktschlüssel (XXXXX-XXXXX-XXXXX-XXXXX-XXXXX)" }
  $ProductKey = $ProductKey.Trim().ToUpper()
  if ($ProductKey -notmatch '^([A-Z0-9]{5}-){4}[A-Z0-9]{5}$') { Die "Produktschlüssel hat nicht das Format XXXXX-XXXXX-XXXXX-XXXXX-XXXXX" }
  $cfg = Join-Path $env:TEMP "keyleash-sp-config.xml"
  @"
<Configuration>
  <Package Id="sts"><Setting Id="LAUNCHEDFROMSETUPSTS" Value="Yes"/></Package>
  <Package Id="spswfe"><Setting Id="SETUPCALLED" Value="1"/></Package>
  <Logging Type="verbose" Path="%temp%" Template="SharePoint Server Setup(*).log"/>
  <PIDKEY Value="$ProductKey"/>
  <Display Level="none" CompletionNotice="no"/>
  <Setting Id="SETUP_REBOOT" Value="Never"/>
  <Setting Id="SETUPTYPE" Value="CLEAN_INSTALL"/>
  <Setting Id="USINGUIINSTALLMODE" Value="0"/>
</Configuration>
"@ | Set-Content -Encoding UTF8 $cfg
  try {
    Write-Host "  · Setup läuft (10–20 Minuten) …"
    $p = Start-Process (Join-Path $SpMedia "setup.exe") -ArgumentList "/config `"$cfg`"" -Wait -PassThru
  } finally { Remove-Item $cfg -Force -ErrorAction SilentlyContinue }   # enthält den Schlüssel
  if (-not (Test-Path (Join-Path $bin "psconfig.exe"))) { Die "Setup fehlgeschlagen (Exitcode $($p.ExitCode)). Protokoll: $env:TEMP\SharePoint Server Setup*.log" }
  Ok "installiert"
}

# ------------------------------------------------------------ Farm ---
Add-PSSnapin Microsoft.SharePoint.PowerShell -ErrorAction SilentlyContinue
Step "Farm (ein Server: SingleServerFarm)"
$farm = $null
try { $farm = Get-SPFarm -ErrorAction Stop } catch { }
if ($farm) { Ok "Farm vorhanden (Build $($farm.BuildVersion))" }
else {
  $farmCred = Get-Credential "$nb\sp-farm" -Message "Farmkonto"
  $pass = Read-Host "Farm-Passphrase (für weitere Server nötig – aufschreiben)" -AsSecureString
  Write-Host "  · Konfigurationsdatenbank wird angelegt …"
  New-SPConfigurationDatabase -DatabaseName "SP_Config" -DatabaseServer $env:COMPUTERNAME `
    -AdministrationContentDatabaseName "SP_AdminContent" -Passphrase $pass -FarmCredentials $farmCred `
    -LocalServerRole SingleServerFarm
  Install-SPHelpCollection -All
  Initialize-SPResourceSecurity
  Install-SPService
  Install-SPFeature -AllExistingFeatures | Out-Null
  New-SPCentralAdministration -Port $CentralAdminPort -WindowsAuthProvider NTLM
  Install-SPApplicationContent
  Ok "Farm angelegt, Zentraladministration: http://$($env:COMPUTERNAME.ToLower()):$CentralAdminPort"
}

# ------------------------------------------------------------ Webanwendung ---
$url = "http://$WebAppHost.$fqdn"
Step "Webanwendung $url"
if (Get-SPWebApplication -Identity $url -ErrorAction SilentlyContinue) { Ok "vorhanden" }
else {
  $ma = Get-SPManagedAccount -Identity "$nb\sp-webapp" -ErrorAction SilentlyContinue
  if (-not $ma) { $ma = New-SPManagedAccount -Credential (Get-Credential "$nb\sp-webapp" -Message "Konto für den App-Pool") }
  $ap = New-SPAuthenticationProvider
  New-SPWebApplication -Name "Intranet" -Port 80 -HostHeader "$WebAppHost.$fqdn" -URL $url `
    -ApplicationPool "SP-Intranet" -ApplicationPoolAccount $ma -AuthenticationProvider $ap `
    -DatabaseName "SP_Content_Intranet" | Out-Null
  Ok "angelegt"
}
if (-not (Get-SPSite -Identity $url -ErrorAction SilentlyContinue)) {
  New-SPSite -Url $url -OwnerAlias $me -Template "STS#3" -Name "keyleash Intranet" | Out-Null
  Ok "Teamwebsite angelegt (Besitzer $me)"
} else { Ok "Website vorhanden" }

# Aufruf der Website vom Server selbst erlauben (sonst 401 durch die Loopback-Prüfung)
$lsa = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0"
$names = @((Get-ItemProperty $lsa -Name BackConnectionHostNames -ErrorAction SilentlyContinue).BackConnectionHostNames) | Where-Object { $_ }
if ("$WebAppHost.$fqdn" -notin $names) {
  New-ItemProperty $lsa -Name BackConnectionHostNames -PropertyType MultiString -Value (@($names) + "$WebAppHost.$fqdn") -Force | Out-Null
  Ok "BackConnectionHostNames ergänzt"
}

# ------------------------------------------------------------ Ergebnis ---
Step "Ergebnis"
$wa = Get-SPWebApplication -Identity $url
$wc = Join-Path $wa.IisSettings[[Microsoft.SharePoint.Administration.SPUrlZone]::Default].Path.FullName "web.config"
$mk = ([xml](Get-Content $wc -Raw)).configuration.'system.web'.machineKey
Write-Host "  web.config:  $wc"
Write-Host "  machineKey:  $(if ($mk -and $mk.validationKey) { 'vorhanden (Werte werden nicht angezeigt)' } else { 'fehlt' })"
try {
  $r = Invoke-WebRequest $url -UseDefaultCredentials -UseBasicParsing -TimeoutSec 120
  Ok "Website antwortet ($($r.StatusCode))"
} catch { Write-Host "  ! Website antwortet nicht: $($_.Exception.Message) (erster Aufruf dauert, ggf. wiederholen)" -ForegroundColor Yellow }
Write-Host "`nSharePoint läuft. Danach: aktuelles SharePoint-Update (CU) einspielen, dann keyleash-Agent." -ForegroundColor Cyan
