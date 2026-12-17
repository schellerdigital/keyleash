# keyleash-Agent für Windows

*English version below.*

Der Windows-Agent macht dasselbe wie `agent/agent.py` unter Linux: Maschinenschlüssel im TPM, nutzbar nur
mit einem kurzlebigen, zentral signierten Ticket. Geschrieben in C# mit Microsofts TPM-Bibliothek
[TSS.MSR](https://github.com/microsoft/TSS.MSR); unter Windows spricht er über die TPM-Basisdienste (TBS)
mit dem TPM, zum Entwickeln unter Linux mit `swtpm` über TCP. Server, Protokoll und Formate sind dieselben.

Dazu kommt das erste Windows-Szenario: **kurzlebige ASP.NET-Machine-Keys für SharePoint und IIS.**

## Warum Machine Keys

Bei ToolShell (CVE-2025-53770/53771) stahlen Angreifer die ASP.NET-Machine-Keys (`ValidationKey`,
`DecryptionKey`) aus der `web.config`. Damit konnten sie gültigen ViewState fälschen und Code ausführen –
auch nach dem Patch, solange niemand die Schlüssel tauschte. Bei CVE-2026-65660 nennt das kanadische Cyber
Centre „verdächtigen Zugriff auf IIS-Machine-Keys“ als Anzeichen eines Angriffs.

Mit keyleash gibt es keine Machine Keys für immer:

- Der keyleash-Server erzeugt die Schlüssel einer Farm und tauscht sie in einem festen Takt
  (`rotate_s`, z. B. stündlich).
- Ein Server der Farm bekommt sie nur, wenn sein TPM gerade signieren darf: mit gültigem Ticket, ohne
  Sperre, mit seinem Maschinenzertifikat. Die Anfrage signiert das TPM, nicht die Software.
- Der Agent setzt sie lokal: `webconfig` schreibt `<machineKey>` in die `web.config` (IIS/ASP.NET),
  `sharepoint` ruft `Set-SPMachineKey -Local` je Webanwendung auf.
- Erkennt das SIEM einen Angriff, sperrt es über den Rückkanal genau diesen Server. Er bekommt keine
  neuen Schlüssel mehr und fällt aus dem Takt der Farm; die anderen Server rotieren weiter.

Ein gestohlener Schlüssel taugt damit nur bis zur nächsten Rotation.

**Fingerabdruck-Abgleich.** Bei jeder Erneuerung meldet der Agent die SHA-256-Fingerabdrücke der Machine
Keys, die tatsächlich in den überwachten `web.config`-Dateien stehen (`KEYLEASH_MK_WATCH`, im
`webconfig`-Modus automatisch das Ziel). Der Server kennt die Schlüssel, die er ausgegeben hat, und vergleicht
außerhalb der Maschine. Erlaubt sind die aktuelle und die vorige Periode. Alles andere heißt: Jemand hat einen
eigenen Schlüssel untergeschoben, mit dem sich ViewState fälschen ließe, ohne etwas zu stehlen. Folge: Alarm
`machine_key_fremd`; mit `KEYLEASH_MK_STRICT=1` gibt es zusätzlich kein Ticket mehr und damit keine neuen
Schlüssel. Nach der Bereinigung lässt `keyleash-admin mkaccept HOST` genau eine Erneuerung durch, der Agent
setzt dann wieder die richtigen Schlüssel. Gegen das Stehlen des echten Schlüssels hilft der Abgleich nicht,
dafür ist die Rotation da.

## Ehrlich eingeordnet

- **Die Lücke selbst** schließt nur Microsofts Update. Wer Code im SharePoint-Prozess ausführt, sieht den
  aktuellen Schlüssel im Speicher und in der `web.config`. keyleash begrenzt, wie lange er ihn nutzen kann.
- **Machine Keys sind symmetrisch** und für alle Server der Farm gleich. Sie lassen sich nicht ins TPM
  sperren; keyleash schützt die Verteilung und die Laufzeit.
- **Rotation hat Nebenwirkungen.** ASP.NET kennt nur einen Schlüssel: Formulare, die über einen Wechsel
  hinweg offen sind, scheitern beim Absenden, und die Anwendung wird neu geladen. Ob SharePoint-Anmeldungen
  dabei erhalten bleiben, ist noch zu prüfen. Den Takt deshalb nicht zu kurz wählen (Stunde statt Minute).
- **Getestet** ist der Agent unter Linux gegen `swtpm` und den echten keyleash-Server (Aufnahme, Ticket,
  Signatur, Ablauf, Sperre, falsches Prozessgeheimnis, Machine Keys in `web.config`). **Nicht getestet**
  sind Windows selbst (TBS, persistenter SRK 0x81000001) und der SharePoint-Modus (`Set-SPMachineKey -Local`).
  Das ist der nächste Schritt auf einer Windows-Server-VM mit vTPM.

## Bauen

```bash
dotnet publish windows/agent -c Release -r win-x64 --self-contained \
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o dist/windows
```

Ergebnis: `dist/windows/keyleash-agent.exe` (eine Datei, rund 35 MB, braucht kein installiertes .NET).

## Einrichten (Windows Server, als Administrator)

```powershell
.\install.ps1 -Server https://keyleash.example:8743 -ServerCert .\server.pem -Token TOKEN `
              -Farm spfarm -Mode sharepoint -Target "https://intranet.example"
```

Das Skript prüft das TPM (`Get-Tpm`), legt `C:\ProgramData\keyleash` an (nur SYSTEM und Administratoren),
schreibt `agent.env`, nimmt die Maschine auf und richtet die geplante Aufgabe `keyleash-agent` ein (beim
Start, als SYSTEM). Mit Freigabepflicht zeigt der erste Lauf den EK-Fingerabdruck; nach
`keyleash-admin enroll-approve` das Skript erneut starten.

Auf dem keyleash-Server die Farm eintragen:

```json
{"spfarm": {"hosts": ["sp-wfe1", "sp-wfe2", "sp-app1"], "rotate_s": 3600}}
```

als Datei, auf die `KEYLEASH_MK_FARMS` zeigt. Für den SIEM-Rückkanal die Server in `KEYLEASH_SIEM_MAP`
eintragen. Anzeichen, die eine Sperre auslösen sollten, z. B. aus Sysmon oder Defender:

- neue `.aspx` unter `…\TEMPLATE\LAYOUTS\` (ToolShell: `spinstall0.aspx`)
- `w3wp.exe` startet `cmd.exe` oder `powershell.exe`
- Lesezugriffe auf `web.config` durch etwas anderes als IIS und den keyleash-Agenten

## Befehle

```
keyleash-agent enroll | renew [--ttl N] | sign DATEI [-o SIG] | status | ekfp | version
keyleash-agent machinekey FARM [--webconfig PFAD[;PFAD]] [--sharepoint URL[;URL]]
keyleash-agent run          Dauerbetrieb (KEYLEASH_MK_FARM, KEYLEASH_MK_MODE, KEYLEASH_MK_TARGET, KEYLEASH_MK_WATCH)
```

Vorführung unter Linux: `demos/94-windows-machinekey.sh` (braucht .NET 8 SDK und swtpm).

## Zweites Szenario: SQL Server Always Encrypted

Spalten-Hauptschlüssel im TPM des Anwendungsservers, nutzbar nur mit Ticket: SQL Server, DBA und Sicherungen
sehen nur Chiffrat, ein gesperrter Anwendungsserver nach Ablauf seines Tickets auch. Siehe
[`sqlae/README.md`](sqlae/README.md) und `demos/95-sql-always-encrypted.sh`.

---

# keyleash agent for Windows

The Windows agent does what `agent/agent.py` does on Linux: machine keys in the TPM, usable only with a
short-lived, centrally signed ticket. Written in C# with Microsoft's TPM library TSS.MSR; on Windows it talks
to the TPM through the TPM Base Services (TBS), for development on Linux to `swtpm` over TCP. Server,
protocol and formats are the same.

First Windows scenario: **short-lived ASP.NET machine keys for SharePoint and IIS.** In ToolShell
(CVE-2025-53770/53771) attackers stole the machine keys from `web.config` and could forge ViewState even after
patching. With keyleash the server generates the farm's keys and rotates them on a schedule; a farm server
only receives them while its TPM may sign (valid ticket, not revoked), and a SIEM revocation cuts a
compromised server out of the rotation. A stolen key is good only until the next rotation. With every renewal
the agent also reports fingerprints of the keys actually in `web.config`; the server compares them with what it
issued (current and previous period). A planted key raises `machine_key_foreign`; with `KEYLEASH_MK_STRICT=1`
the ticket is refused until an administrator runs `keyleash-admin mkaccept HOST` after cleaning up.

Honest limits: the vulnerability itself is fixed only by Microsoft's update; machine keys are symmetric and
shared across the farm, so they cannot be locked into the TPM; rotation invalidates open forms and reloads the
application (keep the interval at an hour, not a minute). Tested on Linux against `swtpm` and the real
keyleash server; Windows itself (TBS, persistent SRK) and the SharePoint mode (`Set-SPMachineKey -Local`) are
not yet tested.

Build: see above (`dotnet publish … -r win-x64`). Install: `install.ps1` (see above). Demo on Linux:
`demos/94-windows-machinekey.sh`.

Second scenario: SQL Server Always Encrypted with the column master key in the application server's TPM, see
[`sqlae/README.md`](sqlae/README.md) and `demos/95-sql-always-encrypted.sh`.
