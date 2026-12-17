# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
"""Verbindung zum getrennten Signaturdienst (server/remote_signer.py) über den Unix-Socket.
Connection to the separate signing service (server/remote_signer.py) over its Unix socket."""
import json
import os
import socket

from kl.common import LAB_ROOT, b64d, cfg


class SignerError(RuntimeError):
    pass


def socket_path():
    """Gesetzt = Signaturdienst läuft getrennt. Leer = alter Weg im Serverprozess (Lab-Standard)."""
    p = cfg("KEYLEASH_REMOTESIGN_SOCKET", "")
    return os.path.join(LAB_ROOT, p) if p and not os.path.isabs(p) else p


def default_lab_socket():
    return os.path.join(cfg("KEYLEASH_STATE", os.path.join(LAB_ROOT, "state")), "remotesign.sock")


def call(op, path=None, timeout=15, **kw):
    path = path or socket_path()
    if not path:
        raise SignerError("KEYLEASH_REMOTESIGN_SOCKET")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(path)
        s.sendall((json.dumps({"op": op, **kw}) + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    except OSError as e:
        raise SignerError(f"signer {path}: {e}")
    finally:
        s.close()
    r = json.loads(buf or b"{}")
    if "error" in r:
        raise SignerError(r["error"] + (f" ({r['detail']})" if r.get("detail") else ""))
    return r


class SignerKeys:
    """Ersatz für kl.remote.RemoteKeys im Autorisierungsserver: signiert über den Signer."""
    where = "signer"

    def __init__(self, path):
        self.path = path
        self._pub = {}

    def public(self, kid):
        if kid not in self._pub:
            from cryptography.hazmat.primitives import serialization
            self._pub[kid] = serialization.load_pem_public_key(call("public", self.path, kid=kid)["pem"].encode())
        return self._pub[kid]

    def sign_for(self, host, purpose, kid, nonce, digest_hex, client_sig):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
        r = call("sign", self.path, host=host, purpose=purpose, nonce=nonce, digest=digest_hex, sig=client_sig)
        sig = b64d(r["signature"])
        pub = self.public(kid)
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(sig, bytes.fromhex(digest_hex), padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
        else:
            pub.verify(sig, bytes.fromhex(digest_hex), ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        return sig

    def decrypt_for(self, host, purpose, kid, nonce, ciphertext, client_sig):
        from kl.common import b64e
        r = call("decrypt", self.path, host=host, purpose=purpose, nonce=nonce, ct=b64e(ciphertext), sig=client_sig)
        return b64d(r["plaintext"])

    def revoke(self, host):
        return call("revoke", self.path, host=host)
