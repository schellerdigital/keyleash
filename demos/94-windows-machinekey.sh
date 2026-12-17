#!/usr/bin/env bash
# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
# Windows-Agent (C#, TSS.MSR) mit kurzlebigen ASP.NET-Machine-Keys – das SharePoint-Szenario
# (ToolShell-Muster: gestohlene Machine Keys erlauben gefälschten ViewState, auch nach dem Patch).
# Läuft unter Linux gegen ein Software-TPM über TCP; derselbe Code nutzt unter Windows die TPM-Basisdienste.
# Braucht: .NET 8 SDK (dotnet), swtpm.
# Windows agent (C#, TSS.MSR) with short-lived ASP.NET machine keys – the SharePoint scenario.
# Runs on Linux against a software TPM over TCP; on Windows the same code uses the TPM Base Services.
source "$(dirname "$0")/common.sh"
DOTNET=$(command -v dotnet || echo /opt/dotnet/dotnet)
[ -x "$DOTNET" ] || { echo "${R}$(t '.NET 8 SDK fehlt (dotnet)' '.NET 8 SDK missing (dotnet)')${N}"; exit 1; }
command -v swtpm >/dev/null || { echo "${R}swtpm $(t fehlt missing)${N}"; exit 1; }
HOSTN=sp-wfe1 FARM=spfarm WS=$LAB/state/winagent PORT=${KEYLEASH_WIN_SWTPM_PORT:-2331}
mkdir -p "$WS" "$LAB/state/winswtpm"

title "$(t 'Windows-Agent: kurzlebige Machine Keys für eine SharePoint-Farm' 'Windows agent: short-lived machine keys for a SharePoint farm')"

# Software-TPM über TCP (statt der Windows-TPM-Basisdienste)
if ! (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null; then
  swtpm socket --tpm2 --tpmstate dir="$LAB/state/winswtpm" --server type=tcp,port=$PORT \
    --ctrl type=tcp,port=$((PORT + 1)) --flags not-need-init,startup-clear --daemon
  sleep 1
fi
"$DOTNET" build -c Release "$LAB/windows/agent" >/dev/null || { echo "${R}build${N}"; exit 1; }
WC=$W/web.config
WA() { KEYLEASH_TPM=swtpm KEYLEASH_SWTPM=127.0.0.1:$PORT KEYLEASH_HOST_ID=$HOSTN KEYLEASH_AGENT_STATE=$WS \
       KEYLEASH_HOME=$WS KEYLEASH_ENV=/dev/null KEYLEASH_MK_FARM=$FARM KEYLEASH_MK_MODE=webconfig KEYLEASH_MK_TARGET=$WC \
       "$DOTNET" "$LAB/windows/agent/bin/Release/net8.0/keyleash-agent.dll" "$@"; }

# Farm und SIEM-Zuordnung im Server
mkdir -p "$LAB/state/siem"
printf '{"%s": {"hosts": ["%s"], "rotate_s": 60}}\n' "$FARM" "$HOSTN" > "$LAB/state/mk-farms.json"
[ -f "$LAB/state/siem/siem_key.pem" ] || python3 tools/siem-revoke.py keygen "$LAB/state/siem" >/dev/null
printf '{"sp-wfe1": ["%s"]}\n' "$HOSTN" > "$LAB/state/siem/map.json"
changed=0
for kv in "KEYLEASH_MK_FARMS=state/mk-farms.json" "KEYLEASH_SIEM_PUB=state/siem/siem_pub.pem" "KEYLEASH_SIEM_MAP=state/siem/map.json"; do
  grep -q "^${kv%%=*}=" keyleash.env || { echo "$kv" >> keyleash.env; changed=1; }
done
[ $changed = 1 ] && tools/server.sh stop >/dev/null
ensure_server

step "$(t "Aufnahme des Windows-Servers '$HOSTN' (EK, AK, Maschinenschlüssel im TPM)" "Enrolling Windows server '$HOSTN' (EK, AK, machine key in the TPM)")"
if [ -f "$WS/agent.json" ]; then echo "  · $(t 'schon aufgenommen' 'already enrolled')"; else WA enroll || exit 1; fi
pause_min_interval
WA renew --ttl 120

printf '<?xml version="1.0" encoding="utf-8"?>\n<configuration>\n  <system.web>\n    <compilation debug="false" />\n  </system.web>\n</configuration>\n' > "$WC"
rm -f "$WS/mk-$FARM.json"
step "$(t 'Machine Key holen: nur mit gültigem Ticket, signiert im TPM' 'Fetch the machine key: only with a valid ticket, signed in the TPM')"
WA machinekey "$FARM" --webconfig "$WC"
echo "  machineKey: $(grep -o 'validationKey="[0-9A-F]\{16\}' "$WC" | cut -d'"' -f2)…  ($(t 'Rotation alle 60 s im Lab' 'rotation every 60 s in the lab'))"
note "$(t 'Ein gestohlener Schlüssel taugt zum Fälschen von ViewState nur bis zur nächsten Rotation – nicht für immer.' 'A stolen key can forge ViewState only until the next rotation – not forever.')"

step "$(t 'Angreifer schiebt einen eigenen Machine Key unter (ViewState fälschen, ohne zu stehlen)' 'Attacker plants their own machine key (forge ViewState without stealing anything)')"
cp "$WC" "$W/web.config.echt"
sed -i 's/validationKey="[0-9A-F]\{8\}/validationKey="DEADBEEF/' "$WC"
pause_min_interval
WA renew --ttl 120
siem_tail 2 | grep -i machine_key || echo "  ${R}✘ $(t 'kein Alarm' 'no alarm')${N}"
note "$(t 'Der Agent meldet bei jeder Erneuerung den Fingerabdruck; der Server kennt die ausgegebenen Schlüssel. Mit KEYLEASH_MK_STRICT=1 gäbe es kein Ticket mehr.' 'The agent reports the fingerprint with every renewal; the server knows the keys it issued. With KEYLEASH_MK_STRICT=1 there would be no ticket.')"
cp "$W/web.config.echt" "$WC"

step "$(t 'Angriff erkannt (z. B. neue .aspx in LAYOUTS): SIEM lässt sperren' 'Attack detected (e.g. new .aspx in LAYOUTS): the SIEM has keyleash revoke')"
python3 tools/siem-revoke.py send --asset sp-wfe1 --rule sharepoint-webshell \
  --reason "$(t 'neue .aspx in LAYOUTS, w3wp startet PowerShell' 'new .aspx in LAYOUTS, w3wp spawns PowerShell')" \
  --key "$LAB/state/siem/siem_key.pem" | sed 's/^/  /'
step "$(t 'Der gesperrte Server will neue Schlüssel' 'The revoked server asks for new keys')"
rm -f "$WS/mk-$FARM.json"
expect_fail WA machinekey "$FARM" --webconfig "$WC"
pause_min_interval
expect_fail WA renew
note "$(t 'Die übrigen Server der Farm rotieren weiter. Der befallene fällt aus dem Takt und bekommt nichts Neues mehr.' 'The other farm servers keep rotating. The compromised one drops out of step and gets nothing new.')"

step "$(t 'Admin hat den Server bereinigt und entsperrt' 'Administrator has cleaned the server and reinstates it')"
admin_host() { curl -sf -X POST -H 'Content-Type: application/json' -d "{\"host\":\"$HOSTN\"}" "$KEYLEASH_SERVER/admin/$1" >/dev/null; }
admin_host unrevoke && echo "  $(t entsperrt reinstated): $HOSTN"
pause_min_interval
WA renew --ttl 120 && WA machinekey "$FARM" --webconfig "$WC"
siem_tail 5
