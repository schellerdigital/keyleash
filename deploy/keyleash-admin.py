#!/usr/bin/env python3
# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
"""keyleash-admin: Verwaltung des keyleash-Servers im Betrieb (auf dem Server, als root).
keyleash-admin: managing the keyleash server in production (on the server, as root).

  keyleash-admin hosts                          Maschinen, Sperrstatus, letzte Erneuerung
  keyleash-admin enroll-list                    offene Aufnahmeanträge mit EK-Fingerabdruck
  keyleash-admin enroll-approve HOST FINGERPRINT  Antrag freigeben (Fingerabdruck vor Ort prüfen!)
  keyleash-admin enroll-reject HOST             Antrag verwerfen
  keyleash-admin revoke|unrevoke HOST           Maschine sperren / entsperren
                                                (nach automatischer Sperre: forget + Neuaufnahme)
  keyleash-admin forget HOST                    Maschine vergessen (danach neue Aufnahme nötig)
  keyleash-admin siem [-n 20]                   letzte SIEM-Ereignisse
  keyleash-admin signer                         Signaturdienst: Systeme, Sperren, Signaturen im Fenster
  keyleash-admin mkaccept HOST                  nach Bereinigung: einmal Ticket trotz fremdem Machine Key
  keyleash-admin code-register HOST DATEI       Wächter der Code-Prüfung eintragen (öffentlicher Schlüssel)
  keyleash-admin codeaccept HOST                nach Update/Bereinigung: nächsten Code-Bericht als Freigabe übernehmen
  keyleash-admin code-off HOST                  Code-Prüfung für HOST abschalten
                                                (KEYLEASH_MK_STRICT=1), damit der Agent neue Schlüssel setzt
  (revoke/unrevoke/forget/sigreset wirken bei Systemen ohne TPM auch direkt im Signaturdienst;
   aufheben darf dort nur root, nicht der Server)

Die Verwaltungsschnittstelle antwortet nur auf Anfragen von 127.0.0.1.
"""
import argparse
import json
import os
import sys
import time

os.environ.setdefault("KEYLEASH_ENV", "/etc/keyleash/keyleash.env")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "lib"))

from kl import common  # noqa: E402
from kl.common import cfg, get, post  # noqa: E402
from kl.i18n import T  # noqa: E402
from kl import remotesign as ksigner  # noqa: E402


def setup_client():
    listen = cfg("KEYLEASH_LISTEN", "127.0.0.1:8743")
    port = listen.rsplit(":", 1)[1]
    scheme = "https" if cfg("KEYLEASH_TLS_CERT") else "http"
    os.environ["KEYLEASH_SERVER"] = f"{scheme}://127.0.0.1:{port}"
    if scheme == "https":
        os.environ["KEYLEASH_SERVER_CA"] = cfg("KEYLEASH_TLS_CERT")
    common._SSL = None


def ts(v):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(v)) if v else "-"


def main():
    ap = argparse.ArgumentParser(description=T("Verwaltung des keyleash-Servers", "keyleash server administration"))
    ap.add_argument("cmd", choices=["hosts", "enroll-list", "enroll-approve", "enroll-reject", "revoke", "unrevoke",
                                    "forget", "rebaseline", "sigreset", "mkaccept", "code-register", "codeaccept", "code-off",
                                    "siem", "signer"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("-n", type=int, default=20)
    ap.add_argument("--force", action="store_true",
                    help=T("unrevoke trotz automatischer Sperre (nur wenn sicher ist, dass es keine Kopien gibt)",
                           "unrevoke despite an automatic revocation (only if you are sure there are no copies)"))
    a = ap.parse_args()
    setup_client()
    if a.cmd == "siem":
        path = os.path.join(cfg("KEYLEASH_STATE", "/var/lib/keyleash"), "server", "siem.jsonl")
        with open(path) as f:
            for line in f.readlines()[-a.n:]:
                print(line.rstrip())
        return
    if a.cmd == "signer":
        if not ksigner.socket_path():
            sys.exit(T("kein getrennter Signaturdienst (KEYLEASH_REMOTESIGN_SOCKET leer)", "no separate signing service (KEYLEASH_REMOTESIGN_SOCKET empty)"))
        r = ksigner.call("status")
        print(T(f"Signaturdienst: {r['store']}, Grenze {r['limit']} je Zweck in {int(r['window'])} s",
                f"signing service: {r['store']}, limit {r['limit']} per purpose in {int(r['window'])} s"))
        for h, v in sorted(r["hosts"].items()):
            st = T("GESPERRT", "REVOKED") if v["revoked"] else "ok"
            print(f"{h:<32} {st:<9} {', '.join(v['purposes'])}  ({v['signatures_window']} {T('im Fenster', 'in window')})")
        return
    if a.cmd == "hosts":
        r = get("/admin/hosts")
        if not r:
            print(T("keine Maschinen", "no machines"))
        for h, v in sorted(r.items()):
            st = T("GESPERRT", "REVOKED") if v.get("revoked") else "ok"
            if v.get("auto_revoked"):
                st = T("AUTO-GESPERRT", "AUTO-REVOKED")
            if v.get("siem_revoked"):
                st = T("SIEM-GESPERRT", "SIEM-REVOKED")
            last = v.get("last", {})
            print(f"{h:<32} {st:<13} {T('zuletzt', 'last')} {ts(last.get('ts'))}  {last.get('ip', '')}")
            sr = v.get("siem_revoked")
            if sr:
                print("    " + T(f"vom SIEM gesperrt: Gerät {sr.get('asset')}, Regel {sr.get('regel')} – nach Prüfung: keyleash-admin unrevoke {h}",
                                f"revoked by the SIEM: device {sr.get('asset')}, rule {sr.get('regel')} – after review: keyleash-admin unrevoke {h}"))
            ar = v.get("auto_revoked")
            if ar:
                print("    " + T(f"automatisch gesperrt: {ar.get('anzahl')}× {ar.get('grund')} – Neuaufnahme nötig (forget, dann enroll)",
                                f"revoked automatically: {ar.get('anzahl')}× {ar.get('grund')} – re-enrolment required (forget, then enroll)"))
        return
    if a.cmd == "enroll-list":
        r = post("/admin/enroll-list", {})
        if not r:
            print(T("keine offenen Anträge", "no pending requests"))
        for h, v in sorted(r.items()):
            st = T("freigegeben", "approved") if v.get("approved") else T("wartet", "waiting")
            extra = T("  ERNEUTE AUFNAHME eines bekannten Namens", "  RE-ENROLMENT of a known name") if v.get("reenroll") else ""
            print(f"{h:<32} {st:<12} {ts(v.get('requested'))}  {v.get('src')}\n    EK SHA-256: {v.get('ek_sha256')}{extra}")
        return
    if not a.args:
        sys.exit(T("HOST fehlt", "HOST missing"))
    payload = {"host": a.args[0]}
    if a.force:
        payload["force"] = True
    if a.cmd == "enroll-approve":
        if len(a.args) < 2:
            sys.exit(T("Fingerabdruck fehlt: keyleash-admin enroll-approve HOST FINGERABDRUCK",
                       "fingerprint missing: keyleash-admin enroll-approve HOST FINGERPRINT"))
        payload["ek_sha256"] = a.args[1].lower()
    if a.cmd == "code-register":
        if len(a.args) < 2:
            sys.exit(T("Datei fehlt: keyleash-admin code-register HOST watch_pub.pem",
                       "file missing: keyleash-admin code-register HOST watch_pub.pem"))
        payload["watch_pub"] = open(a.args[1], encoding="utf-8-sig").read()
    r = post("/admin/" + a.cmd, payload)
    if a.cmd in ("revoke", "unrevoke", "forget", "sigreset") and ksigner.socket_path() and (r.get("ok") or a.cmd == "revoke"):
        try:   # als root: Admin-Rolle im Signaturdienst
            sr = ksigner.call(a.cmd, host=a.args[0])
            if sr.get("known", True):
                print("✔ " + T("Signaturdienst", "signing service") + ": " + a.cmd + " " + a.args[0])
        except ksigner.SignerError as e:
            print("✘ " + T("Signaturdienst", "signing service") + f": {e}")
    if r.get("ok"):
        print("✔ " + a.cmd + " " + a.args[0])
        if r.get("hook"):
            print("  hook: " + json.dumps(r["hook"], ensure_ascii=False))
    else:
        sys.exit("✘ " + str(r.get("error")))


if __name__ == "__main__":
    main()
