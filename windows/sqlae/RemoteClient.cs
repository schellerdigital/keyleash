// Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
// Client des keyleash-Signaturdienstes für Rechner ohne TPM (wie agent/remote.py, gleiches Protokoll).
//
// Auf dem Rechner liegt nur ein Anmeldeschlüssel (Ed25519), kein Spalten-Hauptschlüssel. Der liegt beim
// keyleash-Server im NetHSM. Jede Anfrage signiert der Client mit dem Anmeldeschlüssel; der Server prüft
// Anmeldung, Absenderadresse, Nonce, Sperre, Betriebsfenster und Menge, bevor das NetHSM signiert oder
// entschlüsselt. Unter Windows ist der Anmeldeschlüssel zusätzlich mit DPAPI (Rechner) geschützt und nur
// für SYSTEM und Administratoren lesbar.
//
// Dateien (KEYLEASH_REMOTE_DIR, Standard %ProgramData%\keyleash\remote): host, client.key, client_pub.pem,
// cert-ZWECK.pem (öffentlicher Schlüssel des Zwecks, vom Server).
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.X509;

namespace Keyleash.SqlAe;

static class RemoteClient
{
    static string Dir
    {
        get
        {
            var d = Config.Get("KEYLEASH_REMOTE_DIR") ?? Path.Combine(Config.BaseDir, "remote");
            if (!Directory.Exists(d)) { Directory.CreateDirectory(d); Secure.RestrictDir(d); }
            return d;
        }
    }

    static string P(string f) => Path.Combine(Dir, f);
    static readonly byte[] Entropy = "keyleash-remote-client"u8.ToArray();

    static string CheckPurpose(string purpose)
    {
        if (!System.Text.RegularExpressions.Regex.IsMatch(purpose ?? "", "^ae-[a-z0-9][a-z0-9_-]{0,28}$"))
            throw new ArgumentException(Config.T("Zweck muss 'ae-…' heißen (a-z, 0-9, _ und -)", "purpose must be 'ae-…' (a-z, 0-9, _ and -)"));
        return purpose;
    }

    // ------------------------------------------------------------ Anmeldeschlüssel ---
    public static int Init(string host)
    {
        if (string.IsNullOrWhiteSpace(host)) throw new ArgumentException("--host");
        if (!File.Exists(P("client.key")))
        {
            var seed = RandomNumberGenerator.GetBytes(32);
            File.WriteAllBytes(P("client.key"), Protect(seed));
            Secure.Restrict(P("client.key"));
            CryptographicOperations.ZeroMemory(seed);
        }
        File.WriteAllText(P("host"), host.Trim() + "\n");
        var pub = Key().GeneratePublicKey();
        var spki = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(pub).GetEncoded();
        var pem = PemEncoding.Write("PUBLIC KEY", spki);
        File.WriteAllText(P("client_pub.pem"), new string(pem) + "\n");
        Agent.Ok(Config.T("Anmeldeschlüssel (Ed25519) bereit: ", "sign-in key (Ed25519) ready: ") + P("client_pub.pem"));
        Console.WriteLine(new string(pem));
        Agent.Info(Config.T("Auf dem keyleash-Server eintragen (als Administrator):", "Register on the keyleash server (as administrator):"));
        Console.WriteLine($"    Windows: & \"C:\\Program Files\\keyleash-server\\keyleash-remote-setup.cmd\" add {host.Trim()} --purpose ae-cmk1 --client-pub client_pub.pem --ip IP-ADRESSE");
        Console.WriteLine($"    Linux:   python3 tools/remote-setup.py add {host.Trim()} --purpose ae-cmk1 --client-pub client_pub.pem --ip IP-ADRESSE");
        return 0;
    }

    // ---- Ed25519-Schlüsseldateien (auch für den Wächter der Code-Prüfung) ----
    /// Legt bei Bedarf einen Schlüssel an (Windows: DPAPI Rechner + nur SYSTEM/Administratoren) und gibt den öffentlichen Teil als PEM zurück.
    internal static string EnsureKey(string path)
    {
        if (!File.Exists(path))
        {
            var seed = RandomNumberGenerator.GetBytes(32);
            File.WriteAllBytes(path, Protect(seed));
            Secure.Restrict(path);
            CryptographicOperations.ZeroMemory(seed);
        }
        var spki = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(LoadKey(path).GeneratePublicKey()).GetEncoded();
        return new string(PemEncoding.Write("PUBLIC KEY", spki)) + "\n";
    }

    internal static Ed25519PrivateKeyParameters LoadKey(string path)
    {
        var seed = Unprotect(File.ReadAllBytes(path));
        try { return new Ed25519PrivateKeyParameters(seed, 0); }
        finally { CryptographicOperations.ZeroMemory(seed); }
    }

    internal static string SignWith(string path, string message)
    {
        var s = new Ed25519Signer();
        s.Init(true, LoadKey(path));
        var m = Encoding.UTF8.GetBytes(message);
        s.BlockUpdate(m, 0, m.Length);
        return Convert.ToBase64String(s.GenerateSignature());
    }

    static byte[] Protect(byte[] d) =>
        OperatingSystem.IsWindows() ? ProtectedData.Protect(d, Entropy, DataProtectionScope.LocalMachine) : d;

    static byte[] Unprotect(byte[] d) =>
        OperatingSystem.IsWindows() ? ProtectedData.Unprotect(d, Entropy, DataProtectionScope.LocalMachine) : d;

    static Ed25519PrivateKeyParameters Key()
    {
        if (!File.Exists(P("client.key")))
            throw new Exception(Config.T("kein Anmeldeschlüssel – zuerst: keyleash-sqlae remote-init --host NAME",
                                         "no sign-in key – first: keyleash-sqlae remote-init --host NAME"));
        var seed = Unprotect(File.ReadAllBytes(P("client.key")));
        try { return new Ed25519PrivateKeyParameters(seed, 0); }
        finally { CryptographicOperations.ZeroMemory(seed); }
    }

    static string Host => File.ReadAllText(P("host")).Trim();

    static string SignIn(string message)
    {
        var s = new Ed25519Signer();
        s.Init(true, Key());
        var m = Encoding.UTF8.GetBytes(message);
        s.BlockUpdate(m, 0, m.Length);
        return Convert.ToBase64String(s.GenerateSignature());
    }

    static string Nonce()
    {
        var n = Server.Post("/remote/nonce", new { host = Host });
        if (n.ContainsKey("error")) throw new Exception(Config.T("Signaturdienst verweigert: ", "signing service refuses: ") + n["error"]);
        return (string)n["nonce"];
    }

    // ------------------------------------------------------------ Schlüssel nutzen ---
    /// Öffentlicher Schlüssel des Zwecks (Zertifikat der keyleash-CA), einmal geholt und gespeichert.
    public static RSA PublicKey(string purpose)
    {
        CheckPurpose(purpose);
        var f = P($"cert-{purpose}.pem");
        if (!File.Exists(f))
        {
            var r = Server.Post("/remote/cert", new { host = Host, purpose });
            if (r.ContainsKey("error")) throw new Exception(Config.T("Zertifikat nicht erhältlich: ", "certificate not available: ") + r["error"]);
            File.WriteAllText(f, (string)r["cert"]);
        }
        using var cert = X509Certificate2.CreateFromPem(File.ReadAllText(f));
        return cert.GetRSAPublicKey() ?? throw new Exception(Config.T("Zweck hat keinen RSA-Schlüssel", "purpose has no RSA key"));
    }

    public static byte[] Sign(string purpose, byte[] digest)
    {
        CheckPurpose(purpose);
        var host = Host;
        var nonce = Nonce();
        var digestHex = Convert.ToHexString(digest).ToLowerInvariant();
        var r = Server.Post("/remote/sign", new
        {
            host, purpose, digest = digestHex, nonce,
            sig = SignIn($"keyleash-remote|{host}|{purpose}|{nonce}|{digestHex}"),
        });
        if (r.ContainsKey("error")) throw new CryptographicException(Config.T("Signaturdienst verweigert: ", "signing service refuses: ") + r["error"]);
        var sig = Convert.FromBase64String((string)r["signature"]);
        using var pub = PublicKey(purpose);
        if (!pub.VerifyHash(digest, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
            throw new CryptographicException(Config.T("Signatur des Dienstes ungültig", "signature from the service is invalid"));
        return sig;
    }

    public static byte[] Decrypt(string purpose, byte[] ciphertext)
    {
        CheckPurpose(purpose);
        var host = Host;
        var nonce = Nonce();
        var ctHash = Convert.ToHexString(SHA256.HashData(ciphertext)).ToLowerInvariant();
        var r = Server.Post("/remote/decrypt", new
        {
            host, purpose, nonce, ct = Convert.ToBase64String(ciphertext),
            sig = SignIn($"keyleash-remote-decrypt|{host}|{purpose}|{nonce}|{ctHash}"),
        });
        if (r.ContainsKey("error")) throw new CryptographicException(Config.T("Signaturdienst verweigert: ", "signing service refuses: ") + r["error"]);
        return Convert.FromBase64String((string)r["plaintext"]);
    }
}
