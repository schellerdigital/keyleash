#!/usr/bin/env bash
# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
# SQL Server Always Encrypted auf einem Rechner OHNE TPM (z. B. eine VM ohne vTPM): Der Spalten-Hauptschlüssel
# liegt beim keyleash-Signaturdienst (im Betrieb im Nitrokey NetHSM). Auf dem Rechner liegt nur ein
# Anmeldeschlüssel. Jede Nutzung prüft der Server: Anmeldung, Absenderadresse, Nonce, Sperre, Menge.
# Eine Sperre wirkt sofort – es gibt kein Ticket, das erst ablaufen müsste.
# Braucht: .NET 8 SDK, einen SQL Server (KEYLEASH_SQL, Database=… wird angelegt).
# SQL Server Always Encrypted on a machine WITHOUT a TPM: the column master key lives with the keyleash
# signing service (NetHSM in production); revocation takes effect immediately.
source "$(dirname "$0")/common.sh"
DOTNET=$(command -v dotnet || echo /opt/dotnet/dotnet)
[ -x "$DOTNET" ] || { echo "${R}$(t '.NET 8 SDK fehlt (dotnet)' '.NET 8 SDK missing (dotnet)')${N}"; exit 1; }
[ -n "${KEYLEASH_SQL:-}" ] || { echo "${R}$(t 'KEYLEASH_SQL fehlt (Verbindungszeichenfolge zum SQL Server)' 'KEYLEASH_SQL missing (SQL Server connection string)')${N}"; exit 1; }
HOSTN=${KEYLEASH_AE_REMOTE_HOST:-sqlserver} RD=$LAB/state/aeremote PURPOSE=ae-cmk1
"$DOTNET" build -c Release "$LAB/windows/sqlae" >/dev/null || { echo "${R}build${N}"; exit 1; }
AE() { env KEYLEASH_REMOTE_DIR="$RD" KEYLEASH_ENV=/dev/null KEYLEASH_SERVER="$KEYLEASH_SERVER" \
       "$DOTNET" "$LAB/windows/sqlae/bin/Release/net8.0/keyleash-sqlae.dll" "$@"; }

mkdir -p "$LAB/state/siem"
[ -f "$LAB/state/siem/siem_key.pem" ] || python3 tools/siem-revoke.py keygen "$LAB/state/siem" >/dev/null
printf '{"%s": ["%s"]}\n' "$HOSTN" "$HOSTN" > "$LAB/state/siem/map.json"
changed=0
for kv in "KEYLEASH_SIEM_PUB=state/siem/siem_pub.pem" "KEYLEASH_SIEM_MAP=state/siem/map.json"; do
  grep -q "^${kv%%=*}=" keyleash.env 2>/dev/null || { echo "$kv" >> keyleash.env; changed=1; }
done
[ $changed = 1 ] && tools/server.sh stop >/dev/null
ensure_server

title "$(t 'SQL Server Always Encrypted ohne TPM: Spalten-Hauptschlüssel beim Signaturdienst (NetHSM)' 'SQL Server Always Encrypted without a TPM: column master key at the signing service (NetHSM)')"

step "$(t "Rechner '$HOSTN' (kein TPM) erzeugt einen Anmeldeschlüssel – nur den" "Machine '$HOSTN' (no TPM) creates a sign-in key – nothing else")"
AE remote-init --host "$HOSTN" | grep -E '✔'
step "$(t 'Administrator trägt ihn ein: Spalten-Hauptschlüssel entsteht beim Signaturdienst, gebunden an die Absenderadresse' 'The administrator registers it: the column master key is created at the signing service, bound to the source address')"
python3 tools/remote-setup.py add "$HOSTN" --purpose "$PURPOSE" --client-pub "$RD/client_pub.pem" --ip 127.0.0.1 | sed 's/^ *//; s/^/  /'

step "$(t 'Datenbank vorbereiten: Spaltenschlüssel erzeugen, beim Signaturdienst verschlüsseln und signieren lassen' 'Prepare the database: create the column key, have the signing service encrypt and sign it')"
AE setup --remote "$PURPOSE" || exit 1

step "$(t 'Die Anwendung schreibt und liest' 'The application writes and reads')"
AE add "Muster GmbH" "DE89370400440532013000" "$(t 'Zahlungsziel 30 Tage' 'payment terms 30 days')"
AE list
step "$(t 'Was SQL Server, DBA und Sicherung sehen' 'What SQL Server, DBAs and backups see')"
AE raw

step "$(t 'Angreifer kopiert den Anmeldeschlüssel und versucht es von einem anderen Rechner' 'An attacker copies the sign-in key and tries from another machine')"
python3 - "$RD" <<'PY' > "$W/ct.bin"
import sys, subprocess
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
c = x509.load_pem_x509_certificate(open(sys.argv[1] + "/cert-ae-cmk1.pem", "rb").read())
sys.stdout.buffer.write(c.public_key().encrypt(b"\0" * 32, padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)))
PY
mkdir -p "$W/kopie" && printf '%s\n' "$HOSTN" > "$W/kopie/host"
python3 - "$RD/client.key" "$W/kopie/client_key.pem" <<'PY'
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
k = ed25519.Ed25519PrivateKey.from_private_bytes(open(sys.argv[1], "rb").read())   # Linux: ohne DPAPI
open(sys.argv[2], "wb").write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
PY
expect_fail python3 agent/remote.py decrypt "$W/ct.bin" --purpose "$PURPOSE" -o "$W/x" --dir "$W/kopie" --source 127.0.0.2
note "$(t 'Unter Windows ist der Anmeldeschlüssel zusätzlich per DPAPI an den Rechner gebunden; eine Kopie allein nützt dort nichts.' 'On Windows the sign-in key is additionally bound to the machine via DPAPI; a copy alone is useless there.')"

step "$(t 'Angriff auf den Rechner erkannt: SIEM lässt sperren – wirkt sofort' 'Attack on the machine detected: the SIEM has it revoked – immediately')"
python3 tools/siem-revoke.py send --asset "$HOSTN" --rule sql-exfiltration \
  --reason "$(t 'ungewöhnliche Massenabfrage auf dbo.Kunden' 'unusual bulk query on dbo.Kunden')" \
  --key "$LAB/state/siem/siem_key.pem" | sed 's/^/  /'
expect_fail AE list
note "$(t 'Kein Ticket, das erst ablaufen muss: Der Signaturdienst öffnet den Spaltenschlüssel ab sofort nicht mehr.' 'No ticket that has to expire first: the signing service stops opening the column key right away.')"

step "$(t 'Admin hat den Rechner bereinigt und entsperrt' 'Administrator has cleaned the machine and reinstates it')"
curl -sf -X POST -H 'Content-Type: application/json' -d "{\"host\":\"$HOSTN\"}" "$KEYLEASH_SERVER/admin/unrevoke" >/dev/null \
  && echo "  $(t entsperrt reinstated): $HOSTN"
[ -S "$LAB/state/remotesign.sock" ] && python3 -c "
import sys; sys.path.insert(0,'lib')
from kl import remotesign as s; s.call('unrevoke', '$LAB/state/remotesign.sock', host='$HOSTN')" >/dev/null 2>&1
AE list
siem_tail 5
