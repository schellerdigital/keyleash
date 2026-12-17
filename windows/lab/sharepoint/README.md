# SharePoint-Testfarm für keyleash (kldemolab)

Eine Farm mit einem Server, um den Windows-Agenten von keyleash mit echten SharePoint-Machine-Keys zu
testen. Domänencontroller: `dc` (172.16.2.10, Windows Server 2025). Neue VM: `sp1`.

| Schritt | Wo | Als | Skript |
|---|---|---|---|
| 1 | dc | Domänen-Admin | `1-dc-vorbereiten.ps1 -SpIp 172.16.2.20` |
| 2 | neue VM | lokaler Admin | `2-sp1-domaenenbeitritt.ps1 -DomainFqdn <domäne> -Ip 172.16.2.20 -Gateway <gw>` |
| 3 | sp1 | Domänen-Admin | `3-sp1-sql.ps1 -SqlMedia E:\` |
| 4 | sp1 | `<DOMÄNE>\sp-setup` | `4-sp1-sharepoint.ps1 -SpMedia F:\` |

**VM sp1 (Hyper-V):** Generation 2, Sicherer Start, *Trusted Platform Module aktivieren*, 16 GB RAM
(fest, kein dynamischer Speicher), 4 vCPU, 150 GB, Windows Server 2025 mit Desktopdarstellung.

**Medien:**

- SQL Server 2022 Developer (kostenlos für Test/Entwicklung): `SQL2022-SSEI-Dev.exe` > *Medien herunterladen* > ISO.
  SQL Express wird von SharePoint nicht unterstützt.
- SharePoint Server Subscription Edition: ISO aus dem Microsoft Download Center (Testversion, 180 Tage).

Die Skripte fragen Passwörter ab und speichern sie nicht. Vor dem Start einmalig:
`Set-ExecutionPolicy -Scope Process Bypass`.

Danach: aktuelles SharePoint-Update einspielen, dann den keyleash-Agenten mit
`install.ps1 -Mode sharepoint -Target http://intranet.<domäne>` einrichten.
