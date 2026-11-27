#!/usr/bin/env python3
# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
"""Beispiel-Regel für den SIEM-Rückkanal: Check Point Gaia, Dynamic-CLI-Daemon (/var/log/dynamicCli.log).

Steht im Betrieb als Korrelationsregel im SIEM; dieses Skript bildet sie für Lab und Vorführung nach.
Es liest Logzeilen (Datei, mitlaufend, oder stdin) und prüft die drei Kennzeichen aus dem
Check-Point-Advisory zu CVE-2026-123039:
  1. empfangener Befehl ohne den erwarteten Clish-Wrapper
  2. Aufruf der system()-Senke (#return_value#)
  3. typische Befehle eines Angriffs (id, whoami, /etc/shadow, nc, /dev/tcp, curl, wget, base64, …)
Bei einem Treffer schickt es EINE signierte Sperranfrage für das Gerät (--asset) an keyleash und
schreibt den Treffer aus. Die Firewall selbst bleibt unberührt; gesperrt werden die keyleash-
Identitäten, die dem Gerät zugeordnet sind (KEYLEASH_SIEM_MAP).

  siem-gaia-watch.py --asset gw-01 --key siem_key.pem [--follow] [DATEI]

Example rule for the SIEM back channel: Check Point Gaia Dynamic CLI daemon. In production this is a
SIEM correlation rule; this script mimics it for the lab and the demo.
"""
import argparse
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location("siem_revoke", os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                                             "siem-revoke.py"))
sr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sr)

WRAPPER = "CPprofile.sh >> /dev/null; export SP_DISTRIBUTE=0; set -o noglob;"
ATTACK = re.compile(r"Received =.*( id;| whoami| /etc/shadow| ncat| nc -| /dev/tcp| curl | wget | base64| useradd| authorized_keys)")


def classify(line):
    """-> (regel, grund) oder None"""
    if "Received =" not in line:
        return None
    if "Received = #return_value#" in line:
        return "gaia-dyncli-system-sink", "Dynamic CLI: Aufruf der system()-Senke / system() sink called"
    if ATTACK.search(line):
        return "gaia-dyncli-attack-cmd", "Dynamic CLI: Angriffsbefehl über den Root-Socket / attack command via root socket"
    if WRAPPER not in line:
        return "gaia-dyncli-no-wrapper", "Dynamic CLI: Befehl ohne Clish-Wrapper / command without clish wrapper"
    return None


def lines(path, follow):
    f = open(path) if path and path != "-" else sys.stdin
    while True:
        line = f.readline()
        if line:
            yield line.rstrip("\n")
        elif follow and f is not sys.stdin:
            time.sleep(0.3)
        else:
            return


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file", nargs="?", default="-")
    ap.add_argument("--asset", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--server"); ap.add_argument("--ca")
    ap.add_argument("--follow", action="store_true", help="Datei mitlesen wie tail -f / follow the file")
    a = ap.parse_args()
    sent = False
    for line in lines(a.file, a.follow):
        hit = classify(line)
        if not hit:
            continue
        rule, reason = hit
        print(f"⚠ {a.asset}: {rule} :: {line[-160:]}", flush=True)
        if sent:
            continue                      # eine Sperre je Gerät genügt; weitere Treffer nur melden
        code, r = sr.send(sr.build(a.asset, rule, reason, line, a.key), a.server, a.ca)
        if code == 200:
            print(f"✔ keyleash: {', '.join(r.get('revoked', [])) or '-'} gesperrt / revoked"
                  + (f" (unbekannt / unknown: {', '.join(r['unknown'])})" if r.get("unknown") else ""), flush=True)
            sent = True
        else:
            print(f"✘ keyleash: {r.get('error')}", flush=True)


if __name__ == "__main__":
    main()
