#!/usr/bin/env bash
# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
# Autorisierungsserver verwalten: start | vorne | stop | status | log | siem | hosts | revoke HOST | unrevoke HOST | rebaseline HOST | sigreset HOST | forget HOST
# Manage the authorisation server: start | vorne (foreground) | stop | status | log | siem | hosts | revoke HOST | unrevoke HOST | rebaseline HOST | sigreset HOST | forget HOST
LAB=$(cd "$(dirname "$0")/.." && pwd); cd "$LAB"; mkdir -p state
source "$LAB/lib/i18n.sh"
source "$LAB/lib/nethsm-check.sh"
URL=$(grep -oP '^KEYLEASH_SERVER=\K\S+' keyleash.env)
running() { curl -sf "$URL/authz" >/dev/null 2>&1; }
SOCK=$(grep -oP '^KEYLEASH_REMOTESIGN_SOCKET=\K\S+' keyleash.env)   # gesetzt = Signaturdienst als eigener Prozess
signer_start() {
  [ -n "$SOCK" ] || return 0
  [ -f state/remotesign.pid ] && kill -0 "$(cat state/remotesign.pid)" 2>/dev/null && return 0
  nohup python3 server/remote_signer.py >> state/remotesign.log 2>&1 & echo $! > state/remotesign.pid
  for _ in $(seq 20); do [ -S "$SOCK" ] && break; sleep 0.25; done
  [ -S "$SOCK" ] && echo "$(t 'Signaturdienst gestartet' 'signing service started') ($SOCK)" || { echo "$(t 'Signaturdienst startet nicht:' 'signing service does not start:')"; tail -3 state/remotesign.log; }
}
adm() { curl -sf -X POST -H 'Content-Type: application/json' -d "{\"host\":\"$2\"}" "$URL/admin/$1" && echo; }
case "${1:-status}" in
  start) running && { echo "$(t 'läuft bereits' 'already running')"; exit 0; }
         nethsm_ready || exit 1
         signer_start
         nohup python3 server/authz_server.py >> state/server.log 2>&1 & echo $! > state/server.pid
         for _ in $(seq 20); do running && break; sleep 0.5; done   # mit NetHSM dauert der Start etwas
         running && echo "$(t gestartet started) ($URL), Log: state/server.log" || { echo "$(t 'Start fehlgeschlagen:' 'Start failed:')"; tail state/server.log; exit 1; } ;;
  vorne|foreground) exec python3 server/authz_server.py ;;   # im Vordergrund / in the foreground
  stop)  [ -f state/server.pid ] && kill "$(cat state/server.pid)" 2>/dev/null; rm -f state/server.pid
         [ -f state/remotesign.pid ] && kill "$(cat state/remotesign.pid)" 2>/dev/null; rm -f state/remotesign.pid; echo "$(t gestoppt stopped)" ;;
  status) running && echo "$(t läuft running) ($URL)" || echo "$(t 'läuft nicht' 'not running')" ;;
  log)   tail -f state/server.log ;;
  siem)  tail -f state/server/siem.jsonl | python3 tools/siem-report.py --lines ;;
  hosts) curl -sf "$URL/admin/hosts" | python3 -m json.tool ;;
  revoke|unrevoke|rebaseline|sigreset|mkaccept|forget) adm "$1" "$2" ;;
  *) [ "${KEYLEASH_LANG:0:2}" = en ] && sed -n 4p "$0" || sed -n 3p "$0" ;;
esac
