# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
<#
.SYNOPSIS
  Schritt 2 – auf der neuen VM (später sp1) als lokaler Administrator ausführen.
  TPM prüfen, feste IP und DNS auf den DC setzen, umbenennen, der Domäne beitreten, Neustart.

.DESCRIPTION
  Die VM: Hyper-V Generation 2, Sicherer Start an, "Trusted Platform Module aktivieren" an,
  mindestens 16 GB RAM (SharePoint + SQL auf einer Maschine), 4 vCPU, 150 GB Platte.

.EXAMPLE
  .\2-sp1-domaenenbeitritt.ps1 -DomainFqdn kldemolab.intra -Ip 172.16.2.20 -Gateway 172.16.2.1
#>
#Requires -RunAsAdministrator
param(
  [Parameter(Mandatory)][string]$DomainFqdn,
  [string]$NewName = "sp1",
  [string]$DcIp = "172.16.2.10",
  [string]$Ip,
  [int]$Prefix = 24,
  [string]$Gateway
)
$ErrorActionPreference = "Stop"
function Die($m) { Write-Host "  ✘ $m" -ForegroundColor Red; exit 1 }

# --- TPM (für den keyleash-Agenten) ---
$tpm = Get-Tpm
if (-not $tpm.TpmPresent) { Die "kein TPM. Hyper-V: VM ausschalten, Einstellungen > Sicherheit > 'Trusted Platform Module aktivieren'." }
if (-not $tpm.TpmReady) { Write-Host "  ! TPM vorhanden, aber nicht bereit (tpm.msc prüfen)" -ForegroundColor Yellow }
else { Write-Host "  ✔ TPM 2.0 bereit" }

# --- RAM ---
$gb = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
if ($gb -lt 14) { Write-Host "  ! nur $gb GB RAM – für SharePoint + SQL 16 GB vorsehen" -ForegroundColor Yellow }

# --- Netzwerk ---
$nic = Get-NetAdapter | Where-Object Status -eq "Up" | Select-Object -First 1
if (-not $nic) { Die "keine aktive Netzwerkkarte" }
if ($Ip) {
  if (-not $Gateway) { Die "-Gateway angeben, wenn -Ip gesetzt ist" }
  Set-NetIPInterface -InterfaceIndex $nic.ifIndex -Dhcp Disabled
  Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
  Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false
  New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $Ip -PrefixLength $Prefix -DefaultGateway $Gateway | Out-Null
  Write-Host "  ✔ IP $Ip/$Prefix, Gateway $Gateway ($($nic.Name))"
}
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $DcIp
Write-Host "  ✔ DNS-Server $DcIp"

try { Resolve-DnsName "_ldap._tcp.dc._msdcs.$DomainFqdn" -Type SRV -ErrorAction Stop | Out-Null; Write-Host "  ✔ DC für $DomainFqdn gefunden" }
catch { Die "kein DC für $DomainFqdn über $DcIp auffindbar – Netz/DNS prüfen" }

# --- Domänenbeitritt ---
$cred = Get-Credential -Message "Domänen-Admin für den Beitritt (z. B. $($DomainFqdn.Split('.')[0].ToUpper())\Administrator)"
$p = @{ DomainName = $DomainFqdn; Credential = $cred; Force = $true }
if ($env:COMPUTERNAME -ne $NewName.ToUpper()) { $p.NewName = $NewName }
Add-Computer @p
Write-Host "  ✔ Beitritt erfolgt. Neustart in 10 s; danach als Domänen-Admin anmelden und 3-sp1-sql.ps1 starten." -ForegroundColor Cyan
Start-Sleep 10
Restart-Computer -Force
