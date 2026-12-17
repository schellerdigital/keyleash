#!/usr/bin/env bash
# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
# SQL Server Always Encrypted: der Spalten-Hauptschlüssel liegt im TPM des Anwendungsservers und ist nur
# mit gültigem keyleash-Ticket nutzbar. Datenbankserver, DBA und gestohlene Sicherungen sehen nur Chiffrat;
# ein gesperrter Anwendungsserver kann nach Ablauf seines Tickets auch nichts mehr entschlüsseln.
# Braucht: .NET 8 SDK (dotnet), swtpm, einen SQL Server (KEYLEASH_SQL, sonst Docker-Container mssql auf 127.0.0.1).
# SQL Server Always Encrypted: the column master key lives in the application server's TPM and works only
# with a valid keyleash ticket.
source "$(dirname "$0")/common.sh"
DOTNET=$(command -v dotnet || echo /opt/dotnet/dotnet)
[ -x "$DOTNET" ] || { echo "${R}$(t '.NET 8 SDK fehlt (dotnet)' '.NET 8 SDK missing (dotnet)')${N}"; exit 1; }
command -v swtpm >/dev/null || { echo "${R}swtpm $(t fehlt missing)${N}"; exit 1; }
HOSTN=${KEYLEASH_AE_HOST:-app1} WS=$LAB/state/aeagent PORT=${KEYLEASH_AE_SWTPM_PORT:-2341} TTL=${KEYLEASH_AE_TTL:-20}
[ -n "${KEYLEASH_SQL:-}" ] || { echo "${R}$(t 'KEYLEASH_SQL fehlt (Verbindungszeichenfolge zum SQL Server)' 'KEYLEASH_SQL missing (SQL Server connection string)')${N}"; exit 1; }
mkdir -p "$WS" "$LAB/state/aeswtpm"

title "$(t 'SQL Server Always Encrypted: Spalten-Hauptschlüssel im TPM, nur mit Ticket' 'SQL Server Always Encrypted: column master key in the TPM, ticket required')"

if ! (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null; then
  swtpm socket --tpm2 --tpmstate dir="$LAB/state/aeswtpm" --server type=tcp,port=$PORT \
    --ctrl type=tcp,port=$((PORT + 1)) --flags not-need-init,startup-clear --daemon
  sleep 1
fi
"$DOTNET" build -c Release "$LAB/windows/sqlae" >/dev/null || { echo "${R}build${N}"; exit 1; }
BIN=$LAB/windows/sqlae/bin/Release/net8.0
envs() { env KEYLEASH_TPM=swtpm KEYLEASH_SWTPM=127.0.0.1:$PORT KEYLEASH_HOST_ID=$HOSTN KEYLEASH_AGENT_STATE=$WS \
         KEYLEASH_HOME=$WS KEYLEASH_ENV=/dev/null "$@"; }
WA() { envs "$DOTNET" "$BIN/keyleash-agent.dll" "$@"; }
AE() { envs "$DOTNET" "$BIN/keyleash-sqlae.dll" "$@"; }

mkdir -p "$LAB/state/siem"
[ -f "$LAB/state/siem/siem_key.pem" ] || python3 tools/siem-revoke.py keygen "$LAB/state/siem" >/dev/null
printf '{"%s": ["%s"]}\n' "$HOSTN" "$HOSTN" > "$LAB/state/siem/map.json"
changed=0
for kv in "KEYLEASH_SIEM_PUB=state/siem/siem_pub.pem" "KEYLEASH_SIEM_MAP=state/siem/map.json"; do
  grep -q "^${kv%%=*}=" keyleash.env 2>/dev/null || { echo "$kv" >> keyleash.env; changed=1; }
done
[ $changed = 1 ] && tools/server.sh stop >/dev/null
ensure_server

step "$(t "Anwendungsserver '$HOSTN' aufnehmen, Spalten-Hauptschlüssel im TPM erzeugen" "Enrol application server '$HOSTN', create the column master key in the TPM")"
if [ -f "$WS/agent.json" ]; then echo "  · $(t 'schon aufgenommen' 'already enrolled')"; else WA enroll || exit 1; fi
pause_min_interval
WA renew --ttl "$TTL" || exit 1
WA ae-key cmk1

step "$(t 'Datenbank vorbereiten: CMK anmelden, Spaltenschlüssel erzeugen, Tabelle mit verschlüsselten Spalten' 'Prepare the database: register the CMK, create the column key, table with encrypted columns')"
AE setup --cmk cmk1 || exit 1

step "$(t 'Die Anwendung schreibt und liest (Treiber ver- und entschlüsselt, TPM öffnet den Spaltenschlüssel)' 'The application writes and reads (driver encrypts and decrypts, the TPM opens the column key)')"
AE add "Muster GmbH" "DE89370400440532013000" "$(t 'Zahlungsziel 30 Tage' 'payment terms 30 days')"
AE add "Beispiel AG" "NL91ABNA0417164300"
AE list

step "$(t 'Was der Datenbankserver, ein DBA oder eine gestohlene Sicherung sieht' 'What the database server, a DBA or a stolen backup sees')"
AE raw
note "$(t 'Der Spaltenschlüssel liegt in der Datenbank nur verschlüsselt; öffnen kann ihn nur das TPM des Anwendungsservers.' 'The column key is stored in the database only in encrypted form; only the application server’s TPM can open it.')"

step "$(t 'Angriff auf den Anwendungsserver erkannt: SIEM lässt sperren' 'Attack on the application server detected: the SIEM has keyleash revoke it')"
python3 tools/siem-revoke.py send --asset "$HOSTN" --rule sql-exfiltration \
  --reason "$(t 'ungewöhnliche Massenabfrage auf dbo.Kunden' 'unusual bulk query on dbo.Kunden')" \
  --key "$LAB/state/siem/siem_key.pem" | sed 's/^/  /'
pause_min_interval
expect_fail WA renew
echo "  · $(t "Das letzte Ticket läuft noch ab (Laufzeit ${TTL}s) …" "The last ticket is still running out (lifetime ${TTL}s) …")"
sleep "$TTL"
expect_fail AE list
note "$(t 'Ohne Ticket öffnet das TPM den Spaltenschlüssel nicht mehr. Die Daten bleiben in der Datenbank, aber unlesbar – auch für den Angreifer auf dem Anwendungsserver.' 'Without a ticket the TPM no longer opens the column key. The data stays in the database but is unreadable – also for the attacker on the application server.')"

step "$(t 'Admin hat den Anwendungsserver bereinigt und entsperrt' 'Administrator has cleaned the application server and reinstates it')"
curl -sf -X POST -H 'Content-Type: application/json' -d "{\"host\":\"$HOSTN\"}" "$KEYLEASH_SERVER/admin/unrevoke" >/dev/null \
  && echo "  $(t entsperrt reinstated): $HOSTN"
pause_min_interval
WA renew --ttl "$TTL" && AE list
siem_tail 4
