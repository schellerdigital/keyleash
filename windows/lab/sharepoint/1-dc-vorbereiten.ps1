# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
<#
.SYNOPSIS
  Schritt 1 – auf dem Domänencontroller (dc) als Domänen-Admin ausführen.
  OU, Dienstkonten und DNS-Einträge für die SharePoint-Testfarm anlegen.

.DESCRIPTION
  - OU "keyleash-lab"
  - Konten sp-setup (Installation, lokaler Admin auf sp1, sysadmin in SQL),
    sp-farm (Farmkonto), sp-webapp (App-Pool der Webanwendung)
  - DNS: A-Eintrag für sp1 und für die Webanwendung "intranet" (A statt CNAME, wegen Kerberos später)
  Passwörter werden abgefragt, nicht gespeichert. Mehrfach ausführbar.

.EXAMPLE
  .\1-dc-vorbereiten.ps1 -SpIp 172.16.2.20
#>
#Requires -RunAsAdministrator
param(
  [string]$OuName = "keyleash-lab",
  [string]$SpHost = "sp1",
  [Parameter(Mandatory)][string]$SpIp,
  [string]$WebAppHost = "intranet"
)
$ErrorActionPreference = "Stop"
Import-Module ActiveDirectory, DnsServer

$dom = Get-ADDomain
Write-Host "`nDomäne: $($dom.DNSRoot)  (NetBIOS: $($dom.NetBIOSName))" -ForegroundColor Cyan

# --- OU ---
$ouPath = "OU=$OuName,$($dom.DistinguishedName)"
if (-not (Get-ADOrganizationalUnit -Filter "Name -eq '$OuName'" -SearchBase $dom.DistinguishedName -SearchScope OneLevel)) {
  New-ADOrganizationalUnit -Name $OuName -Path $dom.DistinguishedName -ProtectedFromAccidentalDeletion $true
  Write-Host "  ✔ OU angelegt: $ouPath"
} else { Write-Host "  · OU vorhanden: $ouPath" }

# --- Dienstkonten ---
$accounts = [ordered]@{
  "sp-setup"  = "SharePoint-Installation (lokaler Admin auf $SpHost, sysadmin in SQL)"
  "sp-farm"   = "SharePoint-Farmkonto"
  "sp-webapp" = "SharePoint App-Pool der Webanwendung"
}
foreach ($name in $accounts.Keys) {
  if (Get-ADUser -Filter "SamAccountName -eq '$name'") { Write-Host "  · Konto vorhanden: $name"; continue }
  do {
    $p1 = Read-Host "Passwort für $name" -AsSecureString
    $p2 = Read-Host "Passwort für $name (Wiederholung)" -AsSecureString
    $same = ([Net.NetworkCredential]::new("", $p1).Password -ceq [Net.NetworkCredential]::new("", $p2).Password)
    if (-not $same) { Write-Host "  ✘ Passwörter verschieden, bitte erneut." -ForegroundColor Red }
  } until ($same)
  New-ADUser -Name $name -SamAccountName $name -UserPrincipalName "$name@$($dom.DNSRoot)" -Path $ouPath `
    -Description $accounts[$name] -AccountPassword $p1 -Enabled $true `
    -PasswordNeverExpires $true -CannotChangePassword $true
  Write-Host "  ✔ Konto angelegt: $($dom.NetBIOSName)\$name"
}

# --- DNS ---
$zone = $dom.DNSRoot
foreach ($n in @($SpHost, $WebAppHost)) {
  $rec = Get-DnsServerResourceRecord -ZoneName $zone -Name $n -RRType A -ErrorAction SilentlyContinue
  if ($rec) { Write-Host "  · DNS vorhanden: $n.$zone -> $($rec.RecordData.IPv4Address)"; continue }
  Add-DnsServerResourceRecordA -ZoneName $zone -Name $n -IPv4Address $SpIp
  Write-Host "  ✔ DNS: $n.$zone -> $SpIp"
}

Write-Host "`nWeiter auf $SpHost mit 2-sp1-domaenenbeitritt.ps1 -DomainFqdn $($dom.DNSRoot)" -ForegroundColor Cyan
