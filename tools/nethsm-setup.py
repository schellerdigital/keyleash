#!/usr/bin/env python3
# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
"""Ticket- und CA-Schlüssel des keyleash-Servers in ein Nitrokey NetHSM verlegen.

  nethsm-setup.py pin       --url URL [--fingerprint SHA256]
        holt das TLS-Zertifikat des NetHSM, zeigt den SHA-256-Fingerabdruck zum Abgleich, speichert es
        als state/server/nethsm-ca.pem, setzt KEYLEASH_NETHSM_CA und entfernt KEYLEASH_NETHSM_INSECURE
  nethsm-setup.py provision --url URL            nur für ein frisches Test-NetHSM (Container)
  nethsm-setup.py import    --url URL [--insecure]
        importiert state/server/authz_key.pem und ca_key.pem (bestehende Maschinen bleiben gültig),
        legt den Operator-Benutzer an, schreibt die Einstellungen in keyleash.env und
        verschiebt die Schlüsseldateien nach state/server/vor-nethsm/ (danach sicher löschen!)
  nethsm-setup.py rbac      [--signer-user USER] [--remove-old]
        trennt die Rechte im NetHSM: Operator „klcore“ nur für Ticket- und CA-Schlüssel (Tag klcore),
        Operator „klremote“ nur für die Zweckschlüssel des Signaturdienstes (Tag klremote). Prüft
        danach auch, dass jeder Operator die Schlüssel des anderen NICHT benutzen kann.
        --remove-old löscht den bisherigen gemeinsamen Operator, wenn alle Prüfungen bestanden sind.
  nethsm-setup.py freeze KEYID [KEYID …]          Schlüssel einfrieren: Tag „klfrozen“, den kein Operator hat.
                                                 Nichts gelöscht; unfreeze hebt es auf.
  nethsm-setup.py check                          Testsignaturen, Rollentrennung, TLS-Modus
  nethsm-setup.py unlock    --url URL            nach Neustart des NetHSM entsperren (Unlock-Passphrase)

Das Administrator-Passwort wird abgefragt (oder KEYLEASH_NETHSM_ADMIN_PASS) und nie gespeichert.
Der Server braucht nur den Operator: der darf signieren, aber keine Schlüssel exportieren oder ändern.
"""
import argparse
import base64
import datetime as dt
import getpass
import hashlib
import os
import secrets
import shutil
import sys

LAB = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
# Betrieb (deploy/server-install.sh): Einstellungen liegen in /etc/keyleash, nicht neben dem Code
if "KEYLEASH_ENV" not in os.environ and not os.path.exists(os.path.join(LAB, "keyleash.env")) \
        and os.path.exists("/etc/keyleash/keyleash.env"):
    os.environ["KEYLEASH_ENV"] = "/etc/keyleash/keyleash.env"
sys.path.insert(0, os.path.join(LAB, "lib"))
from cryptography.hazmat.primitives import serialization  # noqa: E402
from kl.common import cfg, write  # noqa: E402
from kl.i18n import T  # noqa: E402
from kl import keystore  # noqa: E402

SD = os.path.join(cfg("KEYLEASH_STATE", os.path.join(LAB, "state")), "server")
ENV = os.environ.get("KEYLEASH_ENV") or os.path.join(LAB, "keyleash.env")


def b64int(n):
    return base64.b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).decode()


def delenv(key):
    for path in (ENV, SIGNER_ENV) if SIGNER_ENV and key in SHARED else (ENV,):
        _delenv(path, key)


def _delenv(ENV, key):
    if not os.path.exists(ENV):
        return
    lines = open(ENV).read().splitlines()
    out = [l for l in lines if not l.startswith(key + "=")]
    if len(out) != len(lines):
        open(ENV, "w").write("\n".join(out) + "\n")
        print(f"  ✔ {key} " + T("entfernt", "removed"))


def hostport(url):
    from urllib.parse import urlsplit
    u = urlsplit(url)
    if u.scheme != "https" or not u.hostname:
        sys.exit("--url https://HOST:PORT")
    return u.hostname, u.port or 443


def pin(a):
    """Zertifikat anheften. Der Abruf selbst ist ungeprüft (das ist der Punkt), darum der Abgleich:
    Fingerabdruck über einen Weg vergleichen, auf dem kein Angreifer sitzen kann."""
    import ssl
    from cryptography import x509
    host, port = hostport(a.url)
    pem = ssl.get_server_certificate((host, port), timeout=10)
    fp = keystore.cert_fingerprint(pem)
    c = x509.load_pem_x509_certificate(pem.encode())
    print("  NetHSM " + f"{host}:{port}")
    print("    Subject:      " + c.subject.rfc4514_string())
    print("    " + T("gültig bis:   ", "valid until:  ") + (getattr(c, "not_valid_after_utc", None) or c.not_valid_after).strftime("%Y-%m-%d"))
    print("    SHA-256:      " + fp)
    if not keystore.pinned_selfsigned_pem(pem):
        print("  · " + T("nicht selbstsigniert – wird als CA eingetragen, Hostnamenprüfung bleibt an",
                         "not self-signed – stored as CA, hostname checking stays on"))
    if a.fingerprint:
        want = a.fingerprint.replace(":", "").replace(" ", "").upper()
        if want != fp.replace(":", ""):
            sys.exit("  ✘ " + T("Fingerabdruck stimmt NICHT. Nichts gespeichert. Möglicher Angreifer zwischen "
                                "diesem Server und dem NetHSM – oder ein neues Zertifikat auf dem NetHSM.",
                                "fingerprint does NOT match. Nothing stored. Possible attacker between this "
                                "server and the NetHSM – or a new certificate on the NetHSM."))
        print("  ✔ " + T("Fingerabdruck stimmt mit --fingerprint überein", "fingerprint matches --fingerprint"))
    else:
        loop = host in ("127.0.0.1", "::1", "localhost")
        print()
        if loop:
            print("  " + T("Das NetHSM läuft auf diesem Rechner (Loopback). Dazwischen kann niemand sitzen.",
                           "The NetHSM runs on this machine (loopback). Nobody can sit in between."))
        else:
            print("  " + T("Vergleiche den Fingerabdruck mit dem, den das NetHSM selbst zeigt – über einen sicheren Weg,\n"
                           "  z. B. von einem Rechner im Verwaltungsnetz oder per Direktkabel:\n"
                           "    openssl s_client -connect NETHSM:8443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256\n"
                           "  Stimmen sie nicht überein: abbrechen.",
                           "Compare the fingerprint with the one the NetHSM shows itself, over a safe path,\n"
                           "  e.g. from a machine on the management network or via a direct cable:\n"
                           "    openssl s_client -connect NETHSM:8443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256\n"
                           "  If they differ: abort."))
        if not a.yes:
            ans = input("  " + T("Fingerabdruck stimmt? [j/N] ", "Fingerprint matches? [y/N] ")).strip().lower()
            if ans[:1] not in ("j", "y"):
                sys.exit("  ✘ " + T("abgebrochen, nichts gespeichert", "aborted, nothing stored"))
    os.makedirs(SD, mode=0o700, exist_ok=True)
    path = os.path.join(SD, "nethsm-ca.pem")
    write(path, pem, 0o644)
    print("  ✔ " + T(f"Zertifikat gespeichert: {path}", f"certificate stored: {path}"))
    os.environ["KEYLEASH_NETHSM_CA"] = path
    os.environ.pop("KEYLEASH_NETHSM_INSECURE", None)
    # Gegenprobe mit dem neuen Kontext, bevor die Konfiguration umgestellt wird
    try:
        hsm = keystore.NetHSM(url=a.url, user="x", passphrase="x")
        state = hsm.call("GET", "/health/state")["state"]
    except Exception as e:
        sys.exit("  ✘ " + T(f"Verbindung mit angeheftetem Zertifikat scheitert ({e}). keyleash.env unverändert.",
                            f"connection with the pinned certificate fails ({e}). keyleash.env unchanged."))
    print("  ✔ " + T("geprüfte TLS-Verbindung steht, NetHSM: ", "verified TLS connection works, NetHSM: ") + state)
    setenv("KEYLEASH_NETHSM_CA", path, ENV)
    if SIGNER_ENV and os.path.exists(SIGNER_ENV):   # der Signer kann state/ des Servers nicht lesen
        spath = os.path.join(os.path.dirname(SIGNER_ENV), "nethsm-ca.pem")
        write(spath, pem, 0o644)
        setenv("KEYLEASH_NETHSM_CA", spath, SIGNER_ENV)
    delenv("KEYLEASH_NETHSM_INSECURE")
    print("  → " + T("Server neu starten: tools/server.sh stop && tools/server.sh start",
                     "restart the server: tools/server.sh stop && tools/server.sh start"))


def _ok_exists(fn):
    """PUT, der mit 304 (schon vorhanden) antwortet, ist kein Fehler."""
    try:
        fn()
    except keystore.NetHSMError as e:
        if ": 304" not in str(e):
            raise


def ensure_operator(hsm, user, tag, pf, owner=None):
    try:
        hsm.call("GET", f"/users/{user}")
        exists = True
    except keystore.NetHSMError:
        exists = False
    if not exists or not os.path.exists(pf):
        pw = secrets.token_urlsafe(24)
        if exists:
            hsm.call("POST", f"/users/{user}/passphrase", {"passphrase": pw})
        else:
            hsm.call("PUT", f"/users/{user}", {"realName": f"keyleash {tag}", "role": "Operator", "passphrase": pw})
        os.makedirs(os.path.dirname(pf), mode=0o700, exist_ok=True)
        write(pf, pw + "\n", 0o600)
        if hasattr(os, "getuid") and os.getuid() == 0:   # als root (Linux): Datei gehört dem Dienst, dem das Verzeichnis gehört
            import pwd
            if owner:
                pw_ = pwd.getpwnam(owner); uid, gid = pw_.pw_uid, pw_.pw_gid
            else:
                st = os.stat(os.path.dirname(pf)); uid, gid = st.st_uid, st.st_gid
            os.chown(pf, uid, gid)
            owner = pwd.getpwuid(uid).pw_name
        print("  ✔ " + T(f"Operator '{user}' {'neues Passwort' if exists else 'angelegt'} → {pf} (600{', ' + owner if owner else ''})",
                         f"operator '{user}' {'new passphrase' if exists else 'created'} → {pf} (600{', ' + owner if owner else ''})"))
    else:
        print("  · " + T(f"Operator '{user}' vorhanden ({pf})", f"operator '{user}' present ({pf})"))
    _ok_exists(lambda: hsm.call("PUT", f"/users/{user}/tags/{tag}"))
    print(f"  ✔ {user} ← Tag {tag}")


def tag_key(hsm, kid, tag):
    _ok_exists(lambda: hsm.call("PUT", f"/keys/{kid}/restrictions/tags/{tag}"))


def core_kids():
    return (cfg("KEYLEASH_NETHSM_AUTHZ_KEY", "keyleashauthz"), cfg("KEYLEASH_NETHSM_CA_KEY", "keyleashca"))


def setup_rbac(hsm, a):
    from kl import remote as kremote  # noqa: F401  (Schlüssel-IDs „kr…“)
    core_pf = os.path.join(SD, "nethsm-core.pass")
    remote_pf = os.path.join(signer_dir(), "nethsm-remote.pass")
    print("▶ " + T("Operatoren", "Operators"))
    ensure_operator(hsm, keystore.USER_CORE, keystore.TAG_CORE, core_pf)
    ensure_operator(hsm, keystore.USER_REMOTE, keystore.TAG_REMOTE, remote_pf, owner=getattr(a, "signer_user", None))
    print("▶ " + T("Schlüssel", "Keys"))
    ids = [k["id"] for k in hsm.call("GET", "/keys")]
    for kid in core_kids():
        if kid in ids:
            tag_key(hsm, kid, keystore.TAG_CORE)
            print(f"  ✔ {kid} ← Tag {keystore.TAG_CORE}")
    rem = [k for k in ids if k.startswith("kr")]
    for kid in rem:
        tag_key(hsm, kid, keystore.TAG_REMOTE)
    print(f"  ✔ {len(rem)} " + T("Zweckschlüssel", "purpose keys") + f" ← Tag {keystore.TAG_REMOTE}")
    other = [k for k in ids if k not in core_kids() and k not in rem]
    if other:
        print("  ! " + T("fremde Schlüssel ohne keyleash-Tag (unverändert): ", "foreign keys without keyleash tag (unchanged): ")
              + ", ".join(other))
    print("▶ " + T("Einstellungen", "Settings"))
    setenv("KEYLEASH_NETHSM_USER", keystore.USER_CORE, ENV)
    setenv("KEYLEASH_NETHSM_PASS_FILE", core_pf, ENV)
    if SIGNER_ENV and os.path.exists(SIGNER_ENV):
        setenv("KEYLEASH_NETHSM_USER", keystore.USER_REMOTE, SIGNER_ENV)
        setenv("KEYLEASH_NETHSM_PASS_FILE", remote_pf, SIGNER_ENV)
    else:
        setenv("KEYLEASH_REMOTESIGN_NETHSM_USER", keystore.USER_REMOTE, ENV)
        setenv("KEYLEASH_REMOTESIGN_NETHSM_PASS_FILE", remote_pf, ENV)
    os.environ.update(KEYLEASH_NETHSM_USER=keystore.USER_CORE, KEYLEASH_NETHSM_PASS_FILE=core_pf,
                      KEYLEASH_REMOTESIGN_NETHSM_USER=keystore.USER_REMOTE, KEYLEASH_REMOTESIGN_NETHSM_PASS_FILE=remote_pf)
    print("▶ " + T("Prüfung", "Verification"))
    ok = verify_rbac(core_pf, remote_pf, rem[0] if rem else None)
    old = "keyleash"
    try:
        hsm.call("GET", f"/users/{old}")
        has_old = True
    except keystore.NetHSMError:
        has_old = False
    if has_old:
        if ok and getattr(a, "remove_old", False):
            hsm.call("DELETE", f"/users/{old}")
            for f in (os.path.join(SD, "nethsm.pass"),):
                if os.path.exists(f):
                    os.remove(f)
            print("  ✔ " + T(f"bisheriger gemeinsamer Operator '{old}' gelöscht", f"former shared operator '{old}' deleted"))
        elif ok:
            print("  → " + T(f"Der bisherige gemeinsame Operator '{old}' darf noch alles. Löschen: nethsm-setup.py rbac --remove-old",
                             f"The former shared operator '{old}' can still use everything. Delete: nethsm-setup.py rbac --remove-old"))
    if ok:
        print("  → " + T("Server (und Signaturdienst) neu starten", "restart the server (and the signing service)"))
    return ok


def try_sign(pf, user, kid, rsa_key):
    """True, wenn user mit kid signieren darf."""
    import base64 as b64
    hsm = keystore.NetHSM(user=user, passphrase=open(pf).read().strip())
    try:
        if rsa_key:
            hsm.call("POST", f"/keys/{kid}/sign", {"mode": "PKCS1", "message": b64.b64encode(
                keystore.DIGESTINFO_SHA256 + hashlib.sha256(b"keyleash rbac").digest()).decode()})
        else:
            hsm.call("POST", f"/keys/{kid}/sign", {"mode": "ECDSA", "message": b64.b64encode(
                hashlib.sha256(b"keyleash rbac").digest()).decode()})
        return True
    except keystore.NetHSMError as e:
        if ": 403" in str(e) or ": 404" in str(e):
            return False
        raise


def verify_rbac(core_pf, remote_pf, sample_remote_kid):
    ok = True
    authz, _ca = core_kids()
    cases = [(keystore.USER_CORE, core_pf, kid, True, True) for kid in core_kids()]
    cases.append((keystore.USER_REMOTE, remote_pf, authz, True, False))
    if sample_remote_kid:
        cases += [(keystore.USER_REMOTE, remote_pf, sample_remote_kid, False, True),
                  (keystore.USER_CORE, core_pf, sample_remote_kid, False, False)]
    for user, pf, kid, rsa_key, want in cases:
        if not os.path.exists(pf):
            print(f"  · {user}: " + T("Passwortdatei nicht lesbar, übersprungen", "passphrase file not readable, skipped")); continue
        got = try_sign(pf, user, kid, rsa_key)
        good = got == want
        ok &= good
        verb = T("darf", "may") if got else T("darf nicht", "may not")
        print(f"  {'✔' if good else '✘'} {user} {verb} {kid}" + ("" if good else "  ← " + T("FALSCH", "WRONG")))
    if not ok:
        print("  ✘ " + T("Rollentrennung greift nicht. Firmware-Version prüfen (Tags für Operatoren) – nichts gelöscht.",
                         "role separation is not effective. Check the firmware version (operator tags) – nothing deleted."))
    if not sample_remote_kid:
        print("  · " + T("noch kein Zweckschlüssel – Gegenprobe für klremote folgt bei check, sobald einer existiert",
                         "no purpose key yet – the cross-check for klremote follows in check once one exists"))
    return ok


def freeze(a, on=True):
    if not a.keys:
        sys.exit("KEYID")
    hsm = admin_hsm(a)
    for kid in a.keys:
        if on:
            tag_key(hsm, kid, keystore.TAG_FROZEN)
            print(f"  ✔ {kid} ← Tag {keystore.TAG_FROZEN} (" + T("eingefroren", "frozen") + ")")
        else:
            try:
                hsm.call("DELETE", f"/keys/{kid}/restrictions/tags/{keystore.TAG_FROZEN}")
            except keystore.NetHSMError as e:
                if ": 404" not in str(e):
                    raise
            print(f"  ✔ {kid}: " + T("Einfrieren aufgehoben", "unfrozen"))
    if not on:
        return
    ok = True   # Gegenprobe: kein keyleash-Operator darf damit signieren
    for user, pf in ((keystore.USER_CORE, cfg("KEYLEASH_NETHSM_PASS_FILE") or os.path.join(SD, "nethsm-core.pass")),
                     (keystore.USER_REMOTE, cfg("KEYLEASH_REMOTESIGN_NETHSM_PASS_FILE") or os.path.join(signer_dir(), "nethsm-remote.pass"))):
        if not os.access(pf, os.R_OK):
            continue
        for kid in a.keys:
            from cryptography.hazmat.primitives.asymmetric import rsa as _rsa
            pub = serialization.load_pem_public_key(hsm.call("GET", f"/keys/{kid}/public.pem", raw=True))
            rsa_key = isinstance(pub, _rsa.RSAPublicKey)
            got = try_sign(pf, user, kid, rsa_key)
            ok &= not got
            print(f"  {'✘' if got else '✔'} {user} " + (T("darf", "may") if got else T("darf nicht", "may not")) + f" {kid}"
                  + ("  ← " + T("FALSCH", "WRONG") if got else ""))
    sys.exit(0 if ok else 1)


def rbac(a):
    hsm = admin_hsm(a)
    sys.exit(0 if setup_rbac(hsm, a) else 1)


def admin_hsm(a):
    pw = os.environ.get("KEYLEASH_NETHSM_ADMIN_PASS") or getpass.getpass(T("NetHSM-Administrator-Passwort: ", "NetHSM administrator passphrase: "))
    if a.insecure:
        os.environ["KEYLEASH_NETHSM_INSECURE"] = "1"
    return keystore.NetHSM(url=a.url, user="admin", passphrase=pw)


# Betrieb: der Signaturdienst hat eigene Einstellungen (KEYLEASH_REMOTESIGN_ENV, z. B. /etc/keyleash-remotesign/remotesign.env)
SIGNER_ENV = cfg("KEYLEASH_REMOTESIGN_ENV", "")
SHARED = ("KEYLEASH_KEYSTORE", "KEYLEASH_NETHSM_URL", "KEYLEASH_NETHSM_CA", "KEYLEASH_NETHSM_INSECURE")


def signer_dir():
    return cfg("KEYLEASH_REMOTESIGN_STATE") or SD


def setenv(key, val, path=None):
    if path is None:
        _setenv(ENV, key, val)
        if SIGNER_ENV and key in SHARED and os.path.exists(SIGNER_ENV):
            _setenv(SIGNER_ENV, key, val)
        return
    _setenv(path, key, val)


def _setenv(ENV, key, val):
    lines = open(ENV).read().splitlines() if os.path.exists(ENV) else []
    out, done = [], False
    for l in lines:
        if l.startswith(key + "="):
            out.append(f"{key}={val}"); done = True
        else:
            out.append(l)
    if not done:
        out.append(f"{key}={val}")
    open(ENV, "w").write("\n".join(out) + "\n")
    print(f"  ✔ {key}={val}" + (f"  ({ENV})" if SIGNER_ENV else ""))


def provision(a):
    if a.insecure:
        os.environ["KEYLEASH_NETHSM_INSECURE"] = "1"
    hsm = keystore.NetHSM(url=a.url, user="x", passphrase="x")
    state = hsm.call("GET", "/health/state")["state"]
    if state != "Unprovisioned":
        sys.exit(T(f"NetHSM ist bereits eingerichtet ({state})", f"NetHSM is already provisioned ({state})"))
    unlock = getpass.getpass("Unlock-Passphrase (min. 10): ")
    admin = getpass.getpass(T("Administrator-Passwort (min. 10): ", "Administrator passphrase (min. 10): "))
    hsm.call("POST", "/provision", {"unlockPassphrase": unlock, "adminPassphrase": admin,
                                    "systemTime": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})
    print("  ✔ " + T("provisioniert", "provisioned"))


def unlock(a):
    if a.insecure:
        os.environ["KEYLEASH_NETHSM_INSECURE"] = "1"
    hsm = keystore.NetHSM(url=a.url, user="x", passphrase="x")
    state = hsm.call("GET", "/health/state")["state"]
    if state != "Locked":
        print("  · NetHSM: " + state); return
    hsm.call("POST", "/unlock", {"passphrase": getpass.getpass("Unlock-Passphrase: ")})
    print("  ✔ NetHSM: " + hsm.call("GET", "/health/state")["state"])


def do_import(a):
    hsm = admin_hsm(a)
    print("  NetHSM: " + hsm.call("GET", "/health/state")["state"])
    for kid, fname in ((cfg("KEYLEASH_NETHSM_AUTHZ_KEY", "keyleashauthz"), "authz_key.pem"),
                       (cfg("KEYLEASH_NETHSM_CA_KEY", "keyleashca"), "ca_key.pem")):
        p = os.path.join(SD, fname)
        if not os.path.exists(p):
            print("  · " + T(f"{fname} nicht vorhanden (schon importiert?)", f"{fname} not present (already imported?)")); continue
        priv = serialization.load_pem_private_key(open(p, "rb").read(), None)
        k = priv.private_numbers()
        try:   # Schlüssel schon im NetHSM (früherer Import)? Dann nur prüfen, ob er derselbe ist
            have = serialization.load_pem_public_key(hsm.call("GET", f"/keys/{kid}/public.pem", raw=True))
        except keystore.NetHSMError:
            have = None
        if have is not None:
            if have.public_numbers() == priv.public_key().public_numbers():
                print("  · " + T(f"'{kid}' ist schon im NetHSM, identisch mit {fname}", f"'{kid}' is already in the NetHSM, identical to {fname}"))
                continue
            sys.exit("  ✘ " + T(f"'{kid}' im NetHSM ist ein ANDERER Schlüssel als {fname}. Nichts geändert. "
                                f"Prüfen, welcher gilt (Maschinen wurden mit dem bisherigen provisioniert).",
                                f"'{kid}' in the NetHSM is a DIFFERENT key than {fname}. Nothing changed. "
                                f"Check which one is valid (machines were provisioned with the current one)."))
        hsm.call("PUT", f"/keys/{kid}", {"type": "RSA", "mechanisms": ["RSA_Signature_PKCS1"],
                                         "private": {"primeP": b64int(k.p), "primeQ": b64int(k.q),
                                                     "publicExponent": b64int(k.public_numbers.e)}})
        print("  ✔ " + T(f"{fname} → NetHSM-Schlüssel '{kid}'", f"{fname} → NetHSM key '{kid}'"))
    setenv("KEYLEASH_KEYSTORE", "nethsm")
    setenv("KEYLEASH_NETHSM_URL", a.url)
    os.environ["KEYLEASH_NETHSM_URL"] = a.url
    if not setup_rbac(hsm, a):     # Operatoren klcore/klremote mit Tags statt eines gemeinsamen
        sys.exit(1)
    user, pf = keystore.USER_CORE, os.path.join(SD, "nethsm-core.pass")
    if a.insecure:
        setenv("KEYLEASH_NETHSM_INSECURE", "1")
        print("  ! " + T("TLS zum NetHSM ungeprüft. Danach anheften: tools/nethsm-setup.py pin --url " + a.url,
                         "TLS to the NetHSM unverified. Pin it afterwards: tools/nethsm-setup.py pin --url " + a.url))
    for k, v in (("KEYLEASH_KEYSTORE", "nethsm"), ("KEYLEASH_NETHSM_URL", a.url), ("KEYLEASH_NETHSM_USER", user),
                 ("KEYLEASH_NETHSM_PASS_FILE", pf)):
        os.environ[k] = v
    if check(None):
        bk = os.path.join(SD, "vor-nethsm")
        os.makedirs(bk, mode=0o700, exist_ok=True)
        for fname in ("authz_key.pem", "ca_key.pem"):
            if os.path.exists(os.path.join(SD, fname)):
                shutil.move(os.path.join(SD, fname), os.path.join(bk, fname))
        print("  ! " + T(f"Schlüsseldateien nach {bk} verschoben. Offline sichern oder löschen: shred -u {bk}/*.pem",
                         f"key files moved to {bk}. Back them up offline or delete: shred -u {bk}/*.pem"))
        print("  → " + T("Server neu starten: tools/server.sh stop && tools/server.sh start",
                         "restart the server: tools/server.sh stop && tools/server.sh start"))


def check(_a):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    ok = True
    if cfg("KEYLEASH_NETHSM_INSECURE") == "1":
        print("  ! TLS: " + T("UNGEPRÜFT (KEYLEASH_NETHSM_INSECURE=1) – tools/nethsm-setup.py pin", "UNVERIFIED (KEYLEASH_NETHSM_INSECURE=1) – tools/nethsm-setup.py pin"))
    elif cfg("KEYLEASH_NETHSM_CA"):
        ca = cfg("KEYLEASH_NETHSM_CA")
        mode = T("angeheftet", "pinned") if keystore.pinned_selfsigned(ca) else "CA"
        print(f"  ✔ TLS: {mode} ({ca}, SHA-256 {keystore.cert_fingerprint(open(ca).read())[:23]}…)")
    else:
        print("  · TLS: " + T("System-CAs", "system CAs"))
    print("  · " + T("Operator", "operator") + ": " + cfg("KEYLEASH_NETHSM_USER", "keyleash"))
    hsm = keystore.NetHSM()
    for name, kid in ((T("Ticket-Schlüssel", "ticket key"), cfg("KEYLEASH_NETHSM_AUTHZ_KEY", "keyleashauthz")),
                      ("CA", cfg("KEYLEASH_NETHSM_CA_KEY", "keyleashca"))):
        try:
            k = keystore.NetHSMRSAKey(hsm, kid)
            msg = b"keyleash check " + secrets.token_bytes(8)
            k.public_key().verify(k.sign(msg, padding.PKCS1v15(), hashes.SHA256()), msg, padding.PKCS1v15(), hashes.SHA256())
            fp = hashlib.sha256(k.public_key().public_bytes(serialization.Encoding.DER,
                                serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()[:16]
            print(f"  ✔ {name} '{kid}': " + T("Signatur aus dem NetHSM geprüft", "NetHSM signature verified") + f" (SPKI {fp}…)")
        except Exception as e:
            ok = False
            print(f"  ✘ {name} '{kid}': {e}")
    rpf = cfg("KEYLEASH_REMOTESIGN_NETHSM_PASS_FILE") or os.path.join(signer_dir(), "nethsm-remote.pass")
    if cfg("KEYLEASH_NETHSM_USER") == keystore.USER_CORE:
        try:
            sample = next((k["id"] for k in keystore.NetHSM(user=keystore.USER_REMOTE, passphrase=open(rpf).read().strip())
                           .call("GET", "/keys") if k["id"].startswith("kr")), None) if os.access(rpf, os.R_OK) else None
        except keystore.NetHSMError:
            sample = None
        print("  · " + T("Rollentrennung", "role separation") + ":")
        ok &= verify_rbac(cfg("KEYLEASH_NETHSM_PASS_FILE"), rpf, sample)
    else:
        print("  ! " + T("ein gemeinsamer Operator für alle Schlüssel – trennen: nethsm-setup.py rbac",
                         "one shared operator for all keys – separate: nethsm-setup.py rbac"))
    return ok


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["pin", "provision", "import", "rbac", "freeze", "unfreeze", "check", "unlock"])
    ap.add_argument("keys", nargs="*", help=T("freeze/unfreeze: Schlüssel-IDs", "freeze/unfreeze: key IDs"))
    ap.add_argument("--url", default=cfg("KEYLEASH_NETHSM_URL"))
    ap.add_argument("--insecure", action="store_true", help=T("TLS nicht prüfen (nur Lab)", "do not verify TLS (lab only)"))
    ap.add_argument("--fingerprint", help=T("pin: erwarteter SHA-256-Fingerabdruck", "pin: expected SHA-256 fingerprint"))
    ap.add_argument("--yes", "-y", action="store_true", help=T("pin: nicht nachfragen", "pin: do not ask"))
    ap.add_argument("--signer-user", help=T("rbac/import: Systembenutzer des Signaturdienstes (Eigentümer seiner Passwortdatei)",
                                            "rbac/import: system user of the signing service (owner of its passphrase file)"))
    ap.add_argument("--remove-old", action="store_true", help=T("rbac: gemeinsamen Operator 'keyleash' löschen", "rbac: delete the shared operator 'keyleash'"))
    a = ap.parse_args()
    if a.cmd not in ("check", "rbac", "freeze", "unfreeze") and not a.url:
        sys.exit("--url")
    if a.cmd == "pin":
        pin(a)
    elif a.cmd == "provision":
        provision(a)
    elif a.cmd == "unlock":
        unlock(a)
    elif a.cmd in ("freeze", "unfreeze"):
        freeze(a, a.cmd == "freeze")
    elif a.cmd == "rbac":
        rbac(a)
    elif a.cmd == "import":
        do_import(a)
    else:
        sys.exit(0 if check(a) else 1)


if __name__ == "__main__":
    main()
