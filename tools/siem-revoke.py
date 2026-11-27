#!/usr/bin/env python3
# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
"""SIEM-Rückkanal, Seite des SIEM/SOAR: signierte Sperranfrage an keyleash schicken.

  siem-revoke.py keygen DIR
        erzeugt DIR/siem_key.pem (privat, 600 – bleibt beim SIEM) und DIR/siem_pub.pem
        (auf dem keyleash-Server als KEYLEASH_SIEM_PUB eintragen)
  siem-revoke.py send --asset GERÄT --rule REGEL --reason TEXT [--evidence ZEILE]
                      --key DIR/siem_key.pem [--server URL] [--ca SERVER-ZERTIFIKAT]
        sperrt alle keyleash-Identitäten, die dem Gerät in KEYLEASH_SIEM_MAP zugeordnet sind
        (--save DATEI hebt die gesendete Anfrage auf – für die Vorführung einer Wiederholung)
  siem-revoke.py replay DATEI [--server URL]    eine aufgehobene Anfrage noch einmal schicken (Test)

Der Server nimmt nur Sperren an – nie Freigaben. Zeitstempel und Einmalwert machen eine
mitgeschnittene Anfrage wertlos.

SIEM back channel, SIEM/SOAR side: send a signed revocation request to keyleash. The server only
accepts revocations, never releases.
"""
import argparse
import base64
import json
import os
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.request

LAB = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(LAB, "lib"))
from kl.common import cfg, write  # noqa: E402
from kl import siemrevoke  # noqa: E402


def keygen(d):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    os.makedirs(d, mode=0o700, exist_ok=True)
    k = ed25519.Ed25519PrivateKey.generate()
    write(os.path.join(d, "siem_key.pem"), k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                           serialization.NoEncryption()), 0o600)
    write(os.path.join(d, "siem_pub.pem"), k.public_key().public_bytes(serialization.Encoding.PEM,
                                                                       serialization.PublicFormat.SubjectPublicKeyInfo), 0o644)
    print(f"✔ {d}/siem_key.pem (600, bleibt beim SIEM / stays with the SIEM)")
    print(f"✔ {d}/siem_pub.pem → keyleash: KEYLEASH_SIEM_PUB={os.path.abspath(d)}/siem_pub.pem")


def build(asset, rule, reason, evidence, key_path, ts=None, nonce=None):
    from cryptography.hazmat.primitives import serialization
    req = {"asset": asset, "ts": int(ts if ts is not None else time.time()), "nonce": nonce or secrets.token_hex(16),
           "rule": rule, "reason": reason, "evidence": (evidence or "")[:siemrevoke.MAX_EVIDENCE]}
    key = serialization.load_pem_private_key(open(key_path, "rb").read(), None)
    req["sig"] = base64.b64encode(key.sign(siemrevoke.message(req))).decode()
    return req


def send(req, server=None, ca=None):
    server = (server or cfg("KEYLEASH_SERVER", "http://127.0.0.1:8740")).rstrip("/")
    ctx = None
    if server.startswith("https"):
        ctx = ssl.create_default_context(cafile=ca or cfg("KEYLEASH_SERVER_CA") or None)
    r = urllib.request.Request(server + "/siem/revoke", data=json.dumps(req).encode(), method="POST",
                               headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(r, timeout=15, context=ctx) as resp:
            return resp.status, json.load(resp)
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read())
        except Exception:
            return e.code, {"error": str(e)}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["keygen", "send", "replay"])
    ap.add_argument("dir", nargs="?")
    ap.add_argument("--asset"); ap.add_argument("--rule", default=""); ap.add_argument("--reason", default="")
    ap.add_argument("--evidence", default=""); ap.add_argument("--key")
    ap.add_argument("--server"); ap.add_argument("--ca"); ap.add_argument("--save")
    a = ap.parse_args()
    if a.cmd == "keygen":
        keygen(a.dir or "siem-key")
        return
    if a.cmd == "replay":
        code, r = send(json.load(open(a.dir)), a.server, a.ca)
        print(json.dumps(r, ensure_ascii=False))
        sys.exit(0 if code == 200 else 1)
    if not a.asset or not a.key:
        sys.exit("--asset und --key nötig / required")
    req = build(a.asset, a.rule, a.reason, a.evidence, a.key)
    if a.save:
        write(a.save, json.dumps(req), 0o600)
    code, r = send(req, a.server, a.ca)
    print(json.dumps(r, ensure_ascii=False))
    sys.exit(0 if code == 200 else 1)


if __name__ == "__main__":
    main()
