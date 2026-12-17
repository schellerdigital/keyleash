#!/usr/bin/env python3
# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
"""Selbstsigniertes TLS-Zertifikat für den keyleash-Server (Ersatz für den openssl-Aufruf in
deploy/server-install.sh, z. B. unter Windows ohne openssl). Clients heften es an (KEYLEASH_SERVER_CA).

  tls-selfsigned.py --name dc1.kldemo.intra [--name dc1] [--ip 172.16.2.10] --out VERZ

Schreibt VERZ/server.pem und VERZ/server-key.pem (EC P-256, 825 Tage, SAN inkl. 127.0.0.1 und localhost)
und gibt den SHA-256-Fingerabdruck aus. Vorhandene Dateien bleiben unverändert.
"""
import argparse
import datetime as dt
import ipaddress
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--name", action="append", required=True, help="DNS-Name (mehrfach möglich, der erste wird CN)")
    ap.add_argument("--ip", action="append", default=[])
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    cert_p, key_p = os.path.join(a.out, "server.pem"), os.path.join(a.out, "server-key.pem")
    os.makedirs(a.out, exist_ok=True)
    if not os.path.exists(cert_p):
        key = ec.generate_private_key(ec.SECP256R1())
        san = [x509.DNSName(n) for n in dict.fromkeys(a.name + ["localhost"])]
        san += [x509.IPAddress(ipaddress.ip_address(i)) for i in dict.fromkeys(a.ip + ["127.0.0.1"])]
        now = dt.datetime.now(dt.timezone.utc)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, a.name[0])])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=825))
                .add_extension(x509.SubjectAlternativeName(san), critical=False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .sign(key, hashes.SHA256()))
        fd = os.open(key_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        with open(cert_p, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
    cert = x509.load_pem_x509_certificate(open(cert_p, "rb").read())
    fp = cert.fingerprint(hashes.SHA256()).hex().upper()
    print("TLS SHA-256: " + ":".join(fp[i:i + 2] for i in range(0, len(fp), 2)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
