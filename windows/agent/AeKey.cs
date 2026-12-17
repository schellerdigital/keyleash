// Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
// Spalten-Hauptschlüssel (Column Master Key) für SQL Server Always Encrypted im TPM.
//
// Der Schlüssel liegt nicht exportierbar im TPM des Anwendungsservers und hat dieselbe Policy wie der
// Maschinenschlüssel: PolicyAuthorize(keyleash-Server, Host) + PolicyAuthValue. Entschlüsseln und Signieren
// klappen also nur mit gültigem Ticket. Ist der Host gesperrt oder das Ticket abgelaufen, kann die Anwendung
// die Spaltenschlüssel nicht mehr öffnen – und damit die verschlüsselten Spalten nicht mehr lesen.
//
// Dateien im Agent-Verzeichnis: ae-NAME.pub, ae-NAME.priv (vom TPM verschlüsselt), ae-NAME.auth (Prozessgeheimnis),
// ae-NAME.pem (öffentlicher Schlüssel, zum Verschlüsseln neuer Spaltenschlüssel).
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Tpm2Lib;

namespace Keyleash;

public static class AeKey
{
    static readonly Regex NameRe = new("^[a-z0-9][a-z0-9_-]{0,31}$");

    static string P(string name, string ext)
    {
        if (!NameRe.IsMatch(name ?? ""))
            throw new ArgumentException(Config.T("Schlüsselname: a-z, 0-9, _ und -, höchstens 32 Zeichen",
                                                 "key name: a-z, 0-9, _ and -, at most 32 characters"));
        return Path.Combine(Config.StateDir, $"ae-{name}.{ext}");
    }

    static JsonObject Meta() => JsonNode.Parse(File.ReadAllText(Path.Combine(Config.StateDir, "agent.json"))).AsObject();

    public static bool Exists(string name) => File.Exists(P(name, "pub"));

    // ------------------------------------------------------------ anlegen ---
    public static int Create(string name)
    {
        if (Exists(name)) { Agent.Info(Config.T($"Schlüssel '{name}' existiert schon", $"key '{name}' already exists")); return 0; }
        var meta = Meta();
        var host = (string)meta["host"];
        var policy = Wire.KeyPolicy(Wire.Unhex((string)meta["authz_name"]), Wire.PolicyRef(host));
        var auth = RandomNumberGenerator.GetBytes(32);
        using var tpm = new Tpm();
        var (parent, _) = tpm.StorageParent((string)meta["parent"]);
        var priv = tpm.T.Create(parent, new SensitiveCreate(auth, null), Tpm.AeKeyTemplate(policy), null,
            Array.Empty<PcrSelection>(), out TpmPublic pub, out _, out _, out _);
        Agent.WriteSecret(P(name, "auth"), Encoding.ASCII.GetBytes(Wire.Hex(auth)));
        Agent.WriteSecret(P(name, "priv"), Wire.Private(priv));
        File.WriteAllBytes(P(name, "pub"), Wire.Tpm2bPublic(pub));
        using var rsa = ToRsa(pub);
        File.WriteAllText(P(name, "pem"), rsa.ExportSubjectPublicKeyInfoPem() + "\n");
        Agent.Ok(Config.T($"Spalten-Hauptschlüssel '{name}' im TPM erzeugt (nicht exportierbar, nur mit Ticket nutzbar)",
                          $"column master key '{name}' created in the TPM (non-exportable, usable only with a ticket)"));
        Agent.Info(Config.T("Schlüsselpfad für SQL Server: ", "key path for SQL Server: ") + "keyleash:" + name);
        return 0;
    }

    public static int List()
    {
        foreach (var f in Directory.GetFiles(Config.StateDir, "ae-*.pub").OrderBy(x => x))
        {
            var name = Path.GetFileName(f)[3..^4];
            using var rsa = PublicKey(name);
            var fp = Wire.Hex(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo()))[..16];
            Console.WriteLine($"  keyleash:{name}  RSA-2048  SHA-256 {fp}…");
        }
        return 0;
    }

    static RSA ToRsa(TpmPublic pub)
    {
        var rsa = RSA.Create();
        rsa.ImportParameters(new RSAParameters
        {
            Modulus = ((Tpm2bPublicKeyRsa)pub.unique).buffer,
            Exponent = new byte[] { 1, 0, 1 },
        });
        return rsa;
    }

    /// Öffentlicher Teil – ohne TPM und ohne Ticket (Prüfen von Signaturen, Verschlüsseln neuer Spaltenschlüssel).
    public static RSA PublicKey(string name) => ToRsa(Wire.ParseTpm2bPublic(File.ReadAllBytes(P(name, "pub"))));

    // ------------------------------------------------------------ nutzen ---
    /// Lädt den Schlüssel und führt op in einer Ticket-Session aus. Ohne gültiges Ticket verweigert das TPM.
    static T WithKey<T>(string name, Func<Tpm, TpmHandle, AuthSession, T> op)
    {
        var sd = Config.StateDir;
        if (!File.Exists(Path.Combine(sd, "ticket.json"))) throw new TpmError(Config.T("kein Ticket vorhanden", "no ticket available"));
        var t = Ticket.From(JsonNode.Parse(File.ReadAllText(Path.Combine(sd, "ticket.json"))).AsObject());
        var meta = Meta();
        var auth = Wire.Unhex(File.ReadAllText(P(name, "auth")).Trim());
        using var srv = RSA.Create();
        srv.ImportFromPem(File.ReadAllText(Path.Combine(sd, "authz_pub.pem")));
        using var tpm = new Tpm();
        var key = tpm.LoadKeyFiles(P(name, "pub"), P(name, "priv"), (string)meta["parent"]);
        key.SetAuth(auth);
        var s = tpm.TicketSession(t, srv.ExportParameters(false).Modulus);
        try { return op(tpm, key, s); }
        catch (TpmError) { throw; }
        catch (Exception e) { throw new TpmError(Config.T("TPM verweigert: ", "TPM refuses: ") + ErrorText.Short(e)); }
        finally { tpm.Flush(s.Handle); }
    }

    public static byte[] SignDigest(string name, byte[] digest) => WithKey(name, (tpm, k, s) =>
        ((SignatureRsassa)tpm.T[s].Sign(k, digest, new SchemeRsassa(TpmAlgId.Sha256), new TkHashcheck(TpmRh.Null, Array.Empty<byte>()))).sig);

    public static byte[] Decrypt(string name, byte[] ciphertext) => WithKey(name, (tpm, k, s) =>
        tpm.T[s].RsaDecrypt(k, ciphertext, new SchemeOaep(TpmAlgId.Sha256), Array.Empty<byte>()));
}
