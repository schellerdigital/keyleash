#!/usr/bin/env bash
# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
# Kurzfassung für ein Video: SQL Server Always Encrypted auf einem Rechner ohne TPM, Spalten-Hauptschlüssel
# beim keyleash-Signaturdienst. Knappe Ausgabe ohne Pfade, Befehle und Fehlercodes.
# Short version for a video: SQL Server Always Encrypted on a machine without a TPM.
#
#   KEYLEASH_SQL="Server=…;Database=keyleash_reel;…" demos/reel-sql.sh prep
#   demos/reel-sql.sh 1 … 4      Szenen
#   demos/reel-sql.sh siem       Alarme
#   demos/reel-sql.sh clean      Aufnahme-Server stoppen
#
# Getrennt vom normalen Lab: Zustand in state/reel-sql/, Server auf Port 8744, System "sql-prod-01".
LAB=$(cd "$(dirname "$0")/.." && pwd)
RS=$LAB/state/reel-sql
export KEYLEASH_STATE=$RS
export KEYLEASH_SERVER=http://127.0.0.1:8744 KEYLEASH_LISTEN=127.0.0.1:8744
export KEYLEASH_REMOTESIGN_SOCKET=""       # Signaturdienst im Serverprozess (wie unter Windows)
export KEYLEASH_REVOKE_HOOK="" KEYLEASH_ENROLL_APPROVAL=0
export KEYLEASH_SIEM_PUB=$RS/siem/siem_pub.pem KEYLEASH_SIEM_MAP=$RS/siem/map.json
HOSTN=sql-prod-01 PURPOSE=ae-cmk1
source "$(dirname "$0")/common.sh"
DOTNET=$(command -v dotnet || echo /opt/dotnet/dotnet)
BIN=$LAB/windows/sqlae/bin/Release/net8.0
mkdir -p "$RS"
[ -f "$RS/sql.conn" ] && export KEYLEASH_SQL="$(cat "$RS/sql.conn")"
AE() { env KEYLEASH_REMOTE_DIR="$RS/client" KEYLEASH_ENV=/dev/null KEYLEASH_SERVER="$KEYLEASH_SERVER" \
       "$DOTNET" "$BIN/keyleash-sqlae.dll" "$@"; }

scene() { echo; echo "${B}${C}── $1 ──${N}"; }
say()   { echo "  $*"; }
good()  { echo "  ${G}✔${N} $*"; }
deny()  { echo "  ${R}✘${N} $*"; }
reason() {
  if   grep -q "gesperrt\|revoked" "$1"; then t 'System gesperrt' 'host revoked'
  elif grep -q "absender\|sender" "$1"; then t 'falsche Absenderadresse' 'wrong source address'
  else t 'verweigert' 'refused'; fi
}
# Zeilen der Tabelle: Name und IBAN (ohne Notiz, damit es auf eine Videozeile passt)
rows() { python3 -c '
import re, sys
for l in sys.stdin:
    f = re.split(r"\s{2,}", l.strip())
    if len(f) >= 3 and f[0].isdigit():
        print("  %-13s %s" % (f[1], f[2]))
    elif l.strip():
        print(l.rstrip())'; }

case "${1:-}" in
  prep)
    [ -n "${KEYLEASH_SQL:-}" ] || { echo "KEYLEASH_SQL fehlt"; exit 1; }
    printf '%s' "$KEYLEASH_SQL" > "$RS/sql.conn"; chmod 600 "$RS/sql.conn"
    "$DOTNET" build -c Release "$LAB/windows/sqlae" >/dev/null || exit 1
    # Server neu starten: seine Ereignisse erscheinen in der Sprache, mit der er gestartet wurde
    [ -f "$RS/server.pid" ] && kill "$(cat "$RS/server.pid")" 2>/dev/null && sleep 1
    if ! curl -sf "$KEYLEASH_SERVER/authz" >/dev/null; then
      nohup python3 "$LAB/server/authz_server.py" >> "$RS/server.log" 2>&1 & echo $! > "$RS/server.pid"
      for _ in $(seq 20); do curl -sf "$KEYLEASH_SERVER/authz" >/dev/null && break; sleep 0.5; done
    fi
    mkdir -p "$RS/siem"
    [ -f "$RS/siem/siem_key.pem" ] || python3 "$LAB/tools/siem-revoke.py" keygen "$RS/siem" >/dev/null
    printf '{"%s": ["%s"]}\n' "$HOSTN" "$HOSTN" > "$RS/siem/map.json"
    AE remote-init --host "$HOSTN" >/dev/null || exit 1
    python3 "$LAB/tools/remote-setup.py" add "$HOSTN" --purpose "$PURPOSE" --client-pub "$RS/client/client_pub.pem" --ip 127.0.0.1 >/dev/null || exit 1
    curl -sf -X POST -H 'Content-Type: application/json' -d "{\"host\":\"$HOSTN\"}" "$KEYLEASH_SERVER/admin/unrevoke" >/dev/null
    AE setup --remote "$PURPOSE" >/dev/null || exit 1
    # Tabelle leeren (ohne Schlüssel möglich); im Lab läuft SQL Server im Docker-Container "mssql"
    DB=$(echo "$KEYLEASH_SQL" | grep -oP '(?i)database=\K[^;]+')
    PW=$(echo "$KEYLEASH_SQL" | grep -oP '(?i)password=\K[^;]+')
    docker exec mssql /opt/mssql-tools18/bin/sqlcmd -C -S localhost -U sa -P "$PW" -d "$DB" -Q "DELETE FROM dbo.Kunden" >/dev/null
    : > "$RS/server/siem.jsonl"
    echo "prep ok" ;;
  title)
    echo "${B}$(t 'keyleash: Datenbankschlüssel an der Leine – auch ohne TPM' 'keyleash: database keys on a leash – even without a TPM')${N}"
    echo "$(t 'SQL Server Always Encrypted · Schlüssel beim Signaturdienst · Sperre per SIEM' 'SQL Server Always Encrypted · key at the signing service · revoked via SIEM')" ;;
  1)
    scene "$(t 'Die Anwendung schreibt und liest – der Treiber verschlüsselt' 'The application writes and reads – the driver encrypts')"
    AE add "Muster GmbH" "DE89370400440532013000" "$(t 'Zahlungsziel 30 Tage' 'payment terms 30 days')" >/dev/null && \
    AE add "Beispiel AG" "NL91ABNA0417164300" >/dev/null
    AE list | rows ;;
  2)
    scene "$(t 'Was SQL Server, DBA und Sicherung sehen' 'What SQL Server, DBAs and backups see')"
    AE raw | rows
    good "$(t 'Der Schlüssel liegt nicht in der Datenbank, sondern beim Signaturdienst' 'The key is not in the database – the signing service holds it')" ;;
  3)
    scene "$(t 'Angreifer stiehlt den Anmeldeschlüssel und versucht es woanders' 'Attacker steals the sign-in key and tries elsewhere')"
    K=$RS/stolen; mkdir -p "$K"; printf '%s\n' "$HOSTN" > "$K/host"
    python3 - "$RS/client/client.key" "$K/client_key.pem" <<'PY'
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
k = ed25519.Ed25519PrivateKey.from_private_bytes(open(sys.argv[1], "rb").read())
open(sys.argv[2], "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
PY
    python3 - "$RS/client/cert-$PURPOSE.pem" > "$K/ct.bin" <<'PY'
import sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
c = x509.load_pem_x509_certificate(open(sys.argv[1], "rb").read())
sys.stdout.buffer.write(c.public_key().encrypt(b"\0" * 32, padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)))
PY
    if python3 "$LAB/agent/remote.py" decrypt "$K/ct.bin" --purpose "$PURPOSE" -o "$K/x" --dir "$K" --source 127.0.0.2 >"$K/out" 2>&1
    then deny "$(t 'UNERWARTET: hat funktioniert' 'UNEXPECTED: it worked')"
    else deny "$(t 'verweigert' 'refused'): $(reason "$K/out")"; fi ;;
  4)
    scene "$(t 'SIEM erkennt eine Massenabfrage – keyleash sperrt sql-prod-01' 'SIEM detects a bulk query – keyleash revokes sql-prod-01')"
    python3 "$LAB/tools/siem-revoke.py" send --asset "$HOSTN" --rule sql-exfiltration \
      --reason "$(t 'Massenabfrage auf dbo.Kunden' 'bulk query on dbo.Kunden')" --key "$RS/siem/siem_key.pem" >/dev/null
    say "$(t 'Die Anwendung liest wieder:' 'The application reads again:')"
    if AE list >"$RS/out" 2>&1; then deny "$(t 'UNERWARTET: lesbar' 'UNEXPECTED: readable')"
    else deny "$(t 'kein Klartext mehr' 'no more plaintext'): $(reason "$RS/out") – $(t 'sofort' 'immediately')"; fi ;;
  siem)
    scene "SIEM"
    tail -n 30 "$RS/server/siem.jsonl" | python3 -c '
import json, sys, datetime as dt
rows = [json.loads(l) for l in sys.stdin if l.strip()]
rows = [r for r in rows if r["severity"] in ("alarm", "warn")][-3:]
col = {"alarm": "\033[31m", "warn": "\033[33m"}
for r in rows:
    t = dt.datetime.fromisoformat(r["ts"]).astimezone().strftime("%H:%M:%S")
    why = (r.get("grund") or r.get("reason") or r.get("regel") or r.get("rule") or "").replace("_", " ")
    sev, ev, host = r["severity"], r["event"], r["host"]
    print("  %s  %s%-6s\033[0m %-22s %s  %s" % (t, col[sev], sev.upper(), ev, host, why))' ;;
  clean)
    [ -f "$RS/server.pid" ] && kill "$(cat "$RS/server.pid")" 2>/dev/null; rm -f "$RS/server.pid"; echo "gestoppt" ;;
  *) echo "prep | title | 1 | 2 | 3 | 4 | siem | clean"; exit 2 ;;
esac
