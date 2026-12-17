#!/usr/bin/env python3
# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
"""keyleash-remotesign: der Signaturdienst für Systeme ohne TPM als eigener Prozess.

Der Autorisierungsserver hält nur noch Ticket- und CA-Schlüssel. Die Zweckschlüssel der Systeme ohne
TPM benutzt allein dieser Prozess, unter eigenem Systembenutzer und mit eigenem NetHSM-Operator
(Tag „klremote“). Er vertraut dem Server nicht: Jede Anfrage muss die Signatur des Client-
Anmeldeschlüssels tragen, die der Signer gegen sein EIGENES Verzeichnis prüft, und er zählt selbst.
Ein übernommener Autorisierungsserver kann damit keine Signaturen erzeugen, ohne auch den
Anmeldeschlüssel eines Clients zu haben.

keyleash-remotesign: the signing service for systems without a TPM as a separate process. It does not
trust the authorisation server: every request must carry the client's sign-in signature, checked
against the signer's OWN registry, and the signer counts by itself.

Schnittstelle: Unix-Socket, je Verbindung eine JSON-Zeile hin und eine zurück. Wer fragt, erkennt
der Signer am Kernel (SO_PEERCRED), nicht an einer Behauptung in der Anfrage:
  Server (KEYLEASH_REMOTESIGN_CLIENT_USER): sign, decrypt, public, revoke, ping
  Admin  (root oder KEYLEASH_REMOTESIGN_ADMIN_USER): zusätzlich register, unrevoke, forget, status
Sperren darf der Server, aufheben nur der Admin.

  KEYLEASH_REMOTESIGN_SOCKET   Socket (Betrieb /run/keyleash-remotesign/remotesign.sock, Lab state/remotesign.sock)
  KEYLEASH_REMOTESIGN_STATE    Verzeichnis, Lab: state/server (dieselben Schlüsseldateien wie bisher)
  KEYLEASH_REMOTESIGN_NETHSM_USER / _PASS_FILE   eigener Operator, sonst KEYLEASH_NETHSM_USER / _PASS_FILE
"""
import grp
import json
import os
import pwd
import socket
import socketserver
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kl.common import LAB_ROOT, b64d, b64e, cfg  # noqa: E402

# Eigener NetHSM-Operator (vor dem Laden von keystore/remote setzen)
for _k in ("NETHSM_USER", "NETHSM_PASS_FILE"):
    if cfg("KEYLEASH_REMOTESIGN_" + _k):
        os.environ["KEYLEASH_" + _k] = cfg("KEYLEASH_REMOTESIGN_" + _k)

from kl import remote as kremote  # noqa: E402

NONCE_TTL = 3600


def uid_of(name):
    if not name:
        return None
    try:
        return pwd.getpwnam(name).pw_uid
    except KeyError:
        return int(name) if name.isdigit() else None


class Denied(Exception):
    pass


class Signer:
    def __init__(self):
        self.dir = cfg("KEYLEASH_REMOTESIGN_STATE") or os.path.join(cfg("KEYLEASH_STATE", os.path.join(LAB_ROOT, "state")), "server")
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        self.path = os.path.join(self.dir, "remotesign-registry.json")
        self.log_path = os.path.join(self.dir, "remotesign.jsonl")
        self.keys = kremote.RemoteKeys(self.dir)
        self.limit = int(cfg("KEYLEASH_REMOTESIGN_LIMIT") or cfg("KEYLEASH_REMOTE_LIMIT", "10"))
        self.decrypt_limit = int(cfg("KEYLEASH_REMOTESIGN_DECRYPT_LIMIT") or cfg("KEYLEASH_REMOTE_DECRYPT_LIMIT", "120"))
        self.window = float(cfg("KEYLEASH_REMOTESIGN_WINDOW") or cfg("KEYLEASH_SIG_WINDOW", "3600"))
        self.lock = threading.Lock()
        self.reg = json.load(open(self.path)) if os.path.exists(self.path) else {"hosts": {}, "nonces": {}}
        me = os.getuid()
        self.client_uid = uid_of(cfg("KEYLEASH_REMOTESIGN_CLIENT_USER")) if cfg("KEYLEASH_REMOTESIGN_CLIENT_USER") else me
        self.admin_uids = {0}
        if cfg("KEYLEASH_REMOTESIGN_ADMIN_USER"):
            self.admin_uids.add(uid_of(cfg("KEYLEASH_REMOTESIGN_ADMIN_USER")))
        elif me != 0:
            self.admin_uids.add(me)      # Lab: alles läuft unter einem Benutzer

    def save(self):
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.reg, f, indent=1)
        os.replace(tmp, self.path)

    def log(self, event, host, **kw):
        line = json.dumps({"ts": round(time.time(), 3), "event": event, "host": host, **kw}, ensure_ascii=False)
        with open(self.log_path, "a") as f:
            f.write(line + "\n")

    def role(self, uid):
        if uid in self.admin_uids:
            return "admin"
        if uid == self.client_uid:
            return "server"
        return None

    # ---- Aktionen ---------------------------------------------------------

    def handle(self, req, uid):
        role = self.role(uid)
        op = req.get("op")
        if role is None:
            self.log("abgewiesen_fremder_prozess", req.get("host"), uid=uid, op=op)
            raise Denied("signer_kein_zugriff")
        if op == "ping":
            return {"ok": True, "role": role, "store": self.keys.where}
        if op == "public":
            from cryptography.hazmat.primitives import serialization
            pub = self.keys.public(str(req["kid"]))
            return {"pem": pub.public_bytes(serialization.Encoding.PEM,
                                            serialization.PublicFormat.SubjectPublicKeyInfo).decode()}
        if op == "sign":
            return self.sign(req)
        if op == "decrypt":
            return self.decrypt(req)
        if op == "revoke":
            return self.set_revoked(req["host"], True, role)
        if role != "admin":
            self.log("abgewiesen_nur_admin", req.get("host"), uid=uid, op=op)
            raise Denied("signer_nur_admin")
        if op == "register":
            return self.register(req)
        if op == "unrevoke":
            return self.set_revoked(req["host"], False, role)
        if op == "forget":
            with self.lock:
                self.reg["hosts"].pop(req["host"], None)
                self.save()
            self.log("vergessen", req["host"])
            return {"ok": True}
        if op == "sigreset":
            with self.lock:
                h = self.reg["hosts"].get(req["host"])
                if h:
                    h["rsig"] = []
                    h["rdec"] = []
                    self.save()
            self.log("zaehlung_zurueckgesetzt", req["host"])
            return {"ok": True}
        if op == "status":
            return {"hosts": {h: {"purposes": sorted(v["purposes"]), "revoked": v["revoked"],
                                  "signatures_window": len([e for e in v.get("rsig", []) if e[0] > time.time() - self.window])}
                              for h, v in self.reg["hosts"].items()},
                    "store": self.keys.where, "limit": self.limit, "window": self.window}
        raise Denied("signer_unbekannte_aktion")

    def register(self, req):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
        host = str(req["host"])
        if not isinstance(serialization.load_pem_public_key(req["client_pub"].encode()), ed25519.Ed25519PublicKey):
            raise Denied("client_pub_kein_ed25519")
        purposes = {}
        for p in req["purposes"]:
            kid = kremote.key_id(host, p)
            if self.keys.nethsm:
                self.keys.public(kid)         # im NetHSM legt remote-setup.py ihn mit Admin-Rechten an
            else:                             # Datei: der Signer legt ihn selbst an (gehört ihm)
                self.keys.create(kid, rsa_decrypt=kremote.is_decrypt_purpose(p))
            purposes[str(p)] = kid
        with self.lock:
            old = self.reg["hosts"].get(host, {})
            self.reg["hosts"][host] = {"client_pub": req["client_pub"], "purposes": purposes,
                                       "revoked": old.get("revoked", False), "rsig": old.get("rsig", []),
                                       "rdec": old.get("rdec", [])}
            self.save()
        self.log("eingetragen", host, zwecke=sorted(purposes))
        return {"ok": True, "purposes": purposes}

    def set_revoked(self, host, value, role):
        with self.lock:
            h = self.reg["hosts"].get(host)
            if not h:
                return {"ok": True, "known": False}
            h["revoked"] = value
            if not value:                       # unrevoke: Mengenfenster leeren, sonst sperrt die Grenze sofort wieder
                h["rsig"] = []
                h["rdec"] = []
            self.save()
        self.log("gesperrt" if value else "entsperrt", host, durch=role)
        return {"ok": True, "known": True}

    def sign(self, req):
        from cryptography.hazmat.primitives import serialization
        host, purpose = str(req["host"]), str(req["purpose"])
        nonce, digest_hex = str(req["nonce"]), str(req["digest"]).lower()
        h = self.reg["hosts"].get(host)
        if not h:
            raise Denied("signer_unbekannt")
        if h["revoked"]:
            raise Denied("signer_gesperrt")
        kid = h["purposes"].get(purpose)
        if not kid:
            raise Denied("signer_zweck_unbekannt")
        if len(digest_hex) != 64 or any(c not in "0123456789abcdef" for c in digest_hex):
            raise Denied("signer_digest_ungueltig")
        pub = serialization.load_pem_public_key(h["client_pub"].encode())
        try:   # die eigentliche Prüfung: hat der CLIENT genau das angefragt?
            pub.verify(b64d(req["sig"]), kremote.request_message(host, purpose, nonce, digest_hex))
        except Exception:
            self.log("anmeldung_falsch", host, zweck=purpose)
            raise Denied("signer_anmeldung_falsch")
        now = time.time()
        with self.lock:
            self.reg["nonces"] = {k: v for k, v in self.reg["nonces"].items() if v > now}
            if nonce in self.reg["nonces"]:
                self.log("wiederholung", host, zweck=purpose)
                raise Denied("signer_wiederholung")
            win = [e for e in h.get("rsig", []) if e[0] > now - self.window]
            used = sum(1 for e in win if e[1] == purpose)
            if used >= self.limit:
                h["rsig"] = win
                self.log("menge_ueberschritten", host, zweck=purpose, grenze=self.limit)
                raise Denied("signer_menge_ueberschritten")
            self.reg["nonces"][nonce] = now + NONCE_TTL
            win.append([now, purpose])
            h["rsig"] = win
            self.save()
        sig = self.keys.sign(kid, bytes.fromhex(digest_hex))
        self.log("signiert", host, zweck=purpose, anzahl_fenster=used + 1)
        return {"signature": b64e(sig), "count": used + 1, "limit": self.limit}


    def decrypt(self, req):
        """Spaltenschlüssel öffnen (Zwecke "ae-…"). Dieselben Prüfungen wie beim Signieren, eigene Zählung."""
        import hashlib
        from cryptography.hazmat.primitives import serialization
        host, purpose, nonce = str(req["host"]), str(req["purpose"]), str(req["nonce"])
        ct = b64d(req["ct"])
        h = self.reg["hosts"].get(host)
        if not h:
            raise Denied("signer_unbekannt")
        if h["revoked"]:
            raise Denied("signer_gesperrt")
        kid = h["purposes"].get(purpose)
        if not kid or not kremote.is_decrypt_purpose(purpose):
            raise Denied("signer_zweck_unbekannt")
        if not 0 < len(ct) <= 1024:
            raise Denied("signer_chiffrat_ungueltig")
        pub = serialization.load_pem_public_key(h["client_pub"].encode())
        try:
            pub.verify(b64d(req["sig"]), kremote.decrypt_message(host, purpose, nonce, hashlib.sha256(ct).hexdigest()))
        except Exception:
            self.log("anmeldung_falsch", host, zweck=purpose, aktion="decrypt")
            raise Denied("signer_anmeldung_falsch")
        now = time.time()
        with self.lock:
            self.reg["nonces"] = {k: v for k, v in self.reg["nonces"].items() if v > now}
            if nonce in self.reg["nonces"]:
                self.log("wiederholung", host, zweck=purpose, aktion="decrypt")
                raise Denied("signer_wiederholung")
            win = [e for e in h.get("rdec", []) if e[0] > now - self.window]
            used = sum(1 for e in win if e[1] == purpose)
            if used >= self.decrypt_limit:
                h["rdec"] = win
                self.log("menge_ueberschritten", host, zweck=purpose, grenze=self.decrypt_limit, aktion="decrypt")
                raise Denied("signer_menge_ueberschritten")
            self.reg["nonces"][nonce] = now + NONCE_TTL
            win.append([now, purpose])
            h["rdec"] = win
            self.save()
        pt = self.keys.decrypt(kid, ct)
        self.log("entschluesselt", host, zweck=purpose, anzahl_fenster=used + 1)
        return {"plaintext": b64e(pt), "count": used + 1, "limit": self.decrypt_limit}


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        cred = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", cred)
        try:
            line = self.rfile.readline(65536)
            req = json.loads(line)
            resp = self.server.signer.handle(req, uid)
        except Denied as e:
            resp = {"error": str(e)}
        except Exception as e:   # nie den Prozess verlieren
            resp = {"error": "signer_fehler", "detail": str(e)[:200]}
        self.wfile.write((json.dumps(resp) + "\n").encode())


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def main():
    from kl import remotesign as ksigner
    path = ksigner.socket_path() or ksigner.default_lab_socket()
    signer = Signer()
    if os.path.exists(path):
        os.unlink(path)
    old = os.umask(0o117)               # Socket 0660: Eigentümer + Gruppe (Betrieb: Gruppe keyleash)
    srv = Server(path, Handler)
    os.umask(old)
    if cfg("KEYLEASH_REMOTESIGN_GROUP"):
        os.chown(path, -1, grp.getgrnam(cfg("KEYLEASH_REMOTESIGN_GROUP")).gr_gid)
    srv.signer = signer
    print(f"keyleash-remotesign: {path} ({signer.keys.where}, client uid {signer.client_uid}, admin {sorted(signer.admin_uids)})",
          flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
