# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
<#
.SYNOPSIS
  AD CS für kldemolab: Unternehmens-Stamm-CA, Zertifikatvorlagen veröffentlichen, automatische
  Registrierung per GPO, Stammzertifikat für Linux (keyleash-Server) exportieren.
  Auf dem DC als Domänen-Admin (Organisations-Admin) ausführen. Mehrfach ausführbar.

.DESCRIPTION
  Abschnitte:
    1. CA konfigurieren, falls die Rolle nur installiert, aber noch nicht eingerichtet ist
    2. Vorlagen prüfen – fehlen sie, zeigt das Skript die Klickschritte in certtmpl.msc und hält an
    3. Vorlagen auf der CA veröffentlichen
    4. GPO "keyleash-lab Autoenrollment" (Computer) anlegen und an die Domäne binden
    5. Registrierung auslösen und prüfen, Stammzertifikat als PEM exportieren

.EXAMPLE
  .\1-ca-einrichten.ps1
#>
#Requires -RunAsAdministrator
param(
  [string]$CaName = "",
  [string]$OutDir = "C:\keyleash-lab"
)
$ErrorActionPreference = "Stop"
function Die($m) { Write-Host "  ✘ $m" -ForegroundColor Red; exit 1 }
function Ok($m) { Write-Host "  ✔ $m" }
function Step($m) { Write-Host "`n▶ $m" -ForegroundColor Cyan }
Import-Module ActiveDirectory, GroupPolicy

$dom = Get-ADDomain
if (-not $CaName) { $CaName = "$($dom.NetBIOSName) Root CA" }
$configNC = (Get-ADRootDSE).configurationNamingContext
$tplBase = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$configNC"
$templates = [ordered]@{
  "keyleashComputer"  = "keyleash Computer"
  "keyleashWebserver" = "keyleash Webserver"
}
New-Item -ItemType Directory -Force $OutDir | Out-Null

# ------------------------------------------------------------ 1. CA ---
Step "Zertifizierungsstelle"
if (-not (Get-WindowsFeature ADCS-Cert-Authority).Installed) { Die "Rolle ADCS-Cert-Authority ist nicht installiert" }
$active = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration" -ErrorAction SilentlyContinue).Active
if ($active) { Ok "eingerichtet: $active" }
else {
  Write-Host "  · Rolle installiert, CA noch nicht eingerichtet – richte Unternehmens-Stamm-CA '$CaName' ein"
  Install-AdcsCertificationAuthority -CAType EnterpriseRootCA -CACommonName $CaName `
    -CryptoProviderName "RSA#Microsoft Software Key Storage Provider" -KeyLength 4096 -HashAlgorithmName SHA256 `
    -ValidityPeriod Years -ValidityPeriodUnits 10 -Force | Out-Null
  $active = $CaName
  Ok "CA '$CaName' eingerichtet (10 Jahre, RSA 4096, SHA-256)"
}
Start-Service certsvc
certutil -ping | Out-Null
if ($LASTEXITCODE -ne 0) { Die "CA antwortet nicht (certutil -ping)" }
Ok "CA antwortet"

# ------------------------------------------------------------ 2. Vorlagen ---
Step "Zertifikatvorlagen"
$missing = @($templates.Keys | Where-Object { -not [adsi]::Exists("LDAP://CN=$_,$tplBase") })
if ($missing.Count -eq 0) { Ok "vorhanden: $($templates.Keys -join ', ')" }
else {
  Write-Host @"
  Fehlt: $($missing -join ', '). Bitte einmalig in certtmpl.msc anlegen, dann dieses Skript erneut starten.

  A) keyleash Computer  (für die automatische Registrierung der Maschinen)
     Rechtsklick auf "Computer" > Vorlage duplizieren
     - Kompatibilität: Zertifizierungsstelle Windows Server 2016, Empfänger Windows 10 / Server 2016
     - Allgemein: Anzeigename "keyleash Computer" (Vorlagenname wird "keyleashComputer"),
       Gültigkeit 1 Jahr, Verlängerung 6 Wochen
     - Kryptografie: Anbieterkategorie "Schlüsselspeicheranbieter", RSA, min. 2048, Hash SHA256
     - Sicherheit: "Domänencomputer" und "Domänencontroller" je: Lesen, Registrieren, Automatisch registrieren
     - Antragstellername: unverändert (aus Active Directory, DNS-Name)

  B) keyleash Webserver  (TLS-Zertifikat für den keyleash-Server, Antrag per CSR von Linux)
     Rechtsklick auf "Webserver" > Vorlage duplizieren
     - Kompatibilität wie oben
     - Allgemein: Anzeigename "keyleash Webserver" (Vorlagenname "keyleashWebserver"), Gültigkeit 1 Jahr
     - Kryptografie: Schlüsselspeicheranbieter, RSA, min. 2048, Hash SHA256
     - Antragstellername: "Informationen werden im Antrag angegeben" (Standard)
     - Sicherheit: unverändert (Domänen-Admins dürfen registrieren)
"@
  exit 2
}

# ------------------------------------------------------------ 3. Veröffentlichen ---
Step "Vorlagen auf der CA veröffentlichen"
$published = (Get-CATemplate).Name
foreach ($t in $templates.Keys) {
  if ($t -in $published) { Ok "schon veröffentlicht: $t" }
  else { Add-CATemplate -Name $t -Force; Ok "veröffentlicht: $t" }
}

# ------------------------------------------------------------ 4. GPO ---
Step "GPO für automatische Registrierung"
$gpoName = "keyleash-lab Autoenrollment"
$gpo = Get-GPO -Name $gpoName -ErrorAction SilentlyContinue
if (-not $gpo) { $gpo = New-GPO -Name $gpoName -Comment "Computerzertifikate automatisch registrieren und erneuern (keyleash-lab)"; Ok "GPO angelegt" }
# AEPolicy 7 = registrieren, abgelaufene erneuern, ausstehende verarbeiten, widerrufene entfernen, Vorlagen aktualisieren
Set-GPRegistryValue -Name $gpoName -Key "HKLM\Software\Policies\Microsoft\Cryptography\AutoEnrollment" `
  -ValueName "AEPolicy" -Type DWord -Value 7 | Out-Null
if (-not ((Get-GPInheritance -Target $dom.DistinguishedName).GpoLinks | Where-Object DisplayName -eq $gpoName)) {
  New-GPLink -Name $gpoName -Target $dom.DistinguishedName -LinkEnabled Yes | Out-Null
  Ok "an $($dom.DNSRoot) gebunden"
} else { Ok "schon an $($dom.DNSRoot) gebunden" }

# ------------------------------------------------------------ 5. Prüfen und exportieren ---
Step "Registrierung auf dem DC auslösen"
gpupdate /target:computer /force | Out-Null
certutil -pulse | Out-Null
$found = $null
foreach ($i in 1..12) {
  Start-Sleep 5
  $found = Get-ChildItem Cert:\LocalMachine\My | Where-Object {
    ($_.Extensions | Where-Object { $_.Oid.Value -eq "1.3.6.1.4.1.311.21.7" } |
      ForEach-Object { $_.Format($false) }) -match "keyleash ?Computer"
  } | Select-Object -First 1
  if ($found) { break }
}
if ($found) { Ok "Zertifikat erhalten: $($found.Subject), gültig bis $($found.NotAfter.ToString('dd.MM.yyyy')), Aussteller $($found.Issuer)" }
else { Write-Host "  ! noch kein keyleash-Computer-Zertifikat. Prüfen: Ereignisanzeige > Anwendung, Quelle CertificateServicesClient-AutoEnrollment" -ForegroundColor Yellow }

Step "Stammzertifikat für Linux"
$der = Join-Path $OutDir "kldemolab-root.cer"
$pem = Join-Path $OutDir "kldemolab-root.pem"
Remove-Item $der, $pem -ErrorAction SilentlyContinue
certutil -ca.cert $der | Out-Null
certutil -encode $der $pem | Out-Null
$ca = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $der
Ok "$pem"
Write-Host "    $($ca.Subject), SHA-256: $(([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($ca.RawData))) -replace '-', '')"
Write-Host "`nFertig. Nächster Schritt: TLS-Zertifikat für den keyleash-Server (CSR auf Linux, Vorlage keyleashWebserver)." -ForegroundColor Cyan
