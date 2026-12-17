// Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
// Aufnahme, Erneuerung, Signieren – derselbe Ablauf und dieselben Formate wie agent/agent.py.
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Tpm2Lib;

namespace Keyleash;

static class Agent
{
    public static void Ok(string m) => Console.WriteLine("  ✔ " + m);
    public static void Info(string m) => Console.WriteLine("  · " + m);
    public static void Bad(string m) => Console.Error.WriteLine("  ✘ " + m);

    static string P(string name) => Path.Combine(Config.StateDir, name);

    /// Geheime Dateien: unter Windows nur SYSTEM und Administratoren (ACL), sonst Modus 600.
    public static void WriteSecret(string path, byte[] data)
    {
        File.WriteAllBytes(path, data);
        Secure.Restrict(path);
    }

    static JsonObject Meta() => JsonNode.Parse(File.ReadAllText(P("agent.json"))).AsObject();

    public static byte[] EkFingerprintSource(Tpm tpm) => Wire.Tpm2bPublic(tpm.Ek().pub);

    // -------------------------------------------------------------- enroll ---
    public static int Enroll()
    {
        var host = Config.HostId;
        Info(Config.T($"Aufnahme für '{host}' (TPM: {Config.Get("KEYLEASH_TPM", OperatingSystem.IsWindows() ? "tbs" : "swtpm")})",
                      $"Enrolling '{host}' (TPM: {Config.Get("KEYLEASH_TPM", OperatingSystem.IsWindows() ? "tbs" : "swtpm")})"));
        var srv = Server.Get("/authz");
        if (srv.ContainsKey("error")) { Bad((string)srv["error"]); return 1; }
        File.WriteAllText(P("authz_pub.pem"), (string)srv["authz_pub"]);
        var authzName = Wire.Unhex((string)srv["authz_name"]);

        using var tpm = new Tpm();
        var (ek, ekPub) = tpm.Ek();
        var (akPriv, akPub) = tpm.CreateAk(ek);
        WriteSecret(P("ak.priv"), Wire.Private(akPriv));
        File.WriteAllBytes(P("ak.pub"), Wire.Tpm2bPublic(akPub));
        Ok(Config.T("Attestation Key (AK) unter dem Endorsement Key erzeugt", "Attestation key (AK) created under the endorsement key"));

        var r = Server.Post("/enroll/start", new
        {
            host, token = Config.Get("KEYLEASH_ENROLL_TOKEN", "lab-enroll"),
            ek_pub = Wire.B64(Wire.Tpm2bPublic(ekPub)), ak_pub = Wire.B64(Wire.Tpm2bPublic(akPub)),
        });
        if (r.ContainsKey("ek_sha256"))
        {
            Info(Config.T("Aufnahme beantragt. Die Administration gibt sie frei mit:", "Enrolment requested. The administrators approve it with:"));
            Console.WriteLine($"    keyleash-admin enroll-approve {host} {r["ek_sha256"]}");
            Info(Config.T("Danach enroll erneut aufrufen.", "Then run enroll again."));
            return 3;
        }
        if (r.ContainsKey("error")) { Bad(Config.T("Server lehnt ab: ", "Server refuses: ") + r["error"]); return 1; }

        // Nachweis, dass AK und EK im selben TPM liegen
        var ak = tpm.LoadUnderEk(ek, akPriv, akPub);
        var (idObj, encSecret) = Wire.ParseCredential(Wire.Unb64((string)r["credential"]));
        var es = tpm.EkSession();
        var secret = tpm.T[Array.Empty<byte>(), es].ActivateCredential(ak, ek, idObj, encSecret);
        tpm.Flush(es.Handle);
        tpm.Flush(ek);                      // Platz im TPM; der EK wird hier nicht mehr gebraucht
        Ok(Config.T("Credential mit dem EK entschlüsselt (AK liegt im TPM)", "Credential decrypted with the EK (AK is TPM-resident)"));

        // Maschinenschlüssel: PolicyAuthorize(Server) + PolicyAuthValue
        var policy = Wire.KeyPolicy(authzName, Wire.PolicyRef(host));
        var auth = RandomNumberGenerator.GetBytes(32);
        WriteSecret(P("key.auth"), Encoding.ASCII.GetBytes(Wire.Hex(auth)));
        var (parent, parentKind) = tpm.StorageParent(Config.Get("KEYLEASH_PARENT"));
        var priv = tpm.T.Create(parent, new SensitiveCreate(auth, null), Tpm.MachineKeyTemplate(policy), null,
            Array.Empty<PcrSelection>(), out TpmPublic keyPub, out _, out _, out _);
        WriteSecret(P("key.priv"), Wire.Private(priv));
        File.WriteAllBytes(P("key.pub"), Wire.Tpm2bPublic(keyPub));
        var key = tpm.T.Load(parent, priv, keyPub);
        key.SetAuth(auth);
        Ok(Config.T("Maschinenschlüssel im TPM erzeugt (nicht exportierbar, nur mit Ticket nutzbar)",
                    "Machine key created in the TPM (non-exportable, usable only with a ticket)"));

        // Key Attestation und Referenz-Quote
        var att = tpm.T[auth, Array.Empty<byte>()].Certify(key, ak, null, new SchemeRsassa(TpmAlgId.Sha256), out ISignatureUnion csig);
        tpm.Flush(key);
        var (qa, qs) = tpm.Quote(ak, Wire.Unhex((string)r["nonce"]), (string)r["pcrs"]);

        var f = Server.Post("/enroll/finish", new
        {
            host, secret = Wire.B64(secret), key_pub = Wire.B64(Wire.Tpm2bPublic(keyPub)),
            certify_attest = Wire.B64(att.GetTpmRepresentation()), certify_sig = Wire.B64(((SignatureRsassa)csig).sig),
            quote_attest = Wire.B64(qa), quote_sig = Wire.B64(qs),
        });
        if (f.ContainsKey("error")) { Bad(Config.T("Server lehnt ab: ", "Server refuses: ") + f["error"]); return 1; }
        File.WriteAllText(P("cert.pem"), (string)f["cert"]);
        File.WriteAllText(P("ca.pem"), (string)f["ca"]);
        File.WriteAllText(P("agent.json"), new JsonObject
        {
            ["host"] = host, ["pcrs"] = (string)r["pcrs"], ["authz_name"] = (string)srv["authz_name"], ["parent"] = parentKind,
        }.ToJsonString());
        Ok(Config.T("Zertifikat der Verwaltungs-CA erhalten: ", "Certificate received from the management CA: ") + P("cert.pem"));
        return 0;
    }

    // --------------------------------------------------------------- renew ---
    public static Ticket Renew(bool quiet = false, int ttl = 0)
    {
        var meta = Meta();
        var host = (string)meta["host"];
        var n = Server.Post("/ticket/nonce", new { host });
        if (n.ContainsKey("error")) { Bad(Config.T("Ticket verweigert: ", "Ticket denied: ") + n["error"]); return null; }
        byte[] qa, qs;
        using (var tpm = new Tpm())
        {
            var ak = tpm.LoadAk(Config.StateDir);
            (qa, qs) = tpm.Quote(ak, Wire.Unhex((string)n["nonce"]), (string)meta["pcrs"]);
        }
        var req = new JsonObject
        {
            ["host"] = host, ["nonce"] = (string)n["nonce"], ["quote_attest"] = Wire.B64(qa), ["quote_sig"] = Wire.B64(qs),
            ["sig_count"] = 0, ["sig_purposes"] = new JsonObject(),
        };
        if (ttl > 0) req["ttl"] = ttl;
        var fps = MachineKey.Fingerprints();
        if (fps.Count > 0)
        {
            var o = new JsonObject();
            foreach (var (k, v) in fps) o[k] = v;
            req["mk_fingerprints"] = o;
        }
        var t = Server.Post("/ticket", req);
        if (t.ContainsKey("error")) { Bad(Config.T("Ticket verweigert: ", "Ticket denied: ") + t["error"]); return null; }
        File.WriteAllText(P("ticket.json"), t.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
        var tk = Ticket.From(t);
        if (!quiet)
            Ok(Config.T($"Ticket erhalten: Laufzeit {tk.Ttl}s, gültig bis TPM-Uhr {tk.ExpiryClock}, bis Neustart-Zähler {tk.MaxResets}",
                        $"Ticket received: lifetime {tk.Ttl}s, valid until TPM clock {tk.ExpiryClock}, up to reset count {tk.MaxResets}"));
        return tk;
    }

    // ---------------------------------------------------------------- sign ---
    /// Signatur mit dem Maschinenschlüssel – nur mit gültigem Ticket (das TPM prüft es).
    public static byte[] SignDigest(byte[] digest)
    {
        if (!File.Exists(P("ticket.json"))) throw new TpmError(Config.T("kein Ticket vorhanden", "no ticket available"));
        var t = Ticket.From(JsonNode.Parse(File.ReadAllText(P("ticket.json"))).AsObject());
        var meta = Meta();
        var auth = Wire.Unhex(File.ReadAllText(P("key.auth")).Trim());
        using var rsa = RSA.Create();
        rsa.ImportFromPem(File.ReadAllText(P("authz_pub.pem")));
        var modulus = rsa.ExportParameters(false).Modulus;
        using var tpm = new Tpm();
        var key = tpm.LoadMachineKey(Config.StateDir, (string)meta["parent"]);
        key.SetAuth(auth);
        var s = tpm.TicketSession(t, modulus);
        try
        {
            // Null-Ticket: kein Hash-Nachweis nötig (der Schlüssel ist nicht restricted)
            var sig = tpm.T[s].Sign(key, digest, new SchemeRsassa(TpmAlgId.Sha256), new TkHashcheck(TpmRh.Null, Array.Empty<byte>()));
            return ((SignatureRsassa)sig).sig;
        }
        catch (Exception e) { throw new TpmError(Config.T("TPM verweigert die Signatur: ", "TPM refuses to sign: ") + ErrorText.Short(e)); }
        finally { tpm.Flush(s.Handle); }
    }

    public static int Sign(string file, string outPath)
    {
        try
        {
            var sig = SignDigest(Wire.Sha256(File.ReadAllBytes(file)));
            File.WriteAllBytes(outPath, sig);
            Ok(Config.T("Signiert: ", "Signed: ") + outPath);
            return 0;
        }
        catch (Exception e) { Bad(e.Message); return 1; }
    }

    public static int Status()
    {
        using var tpm = new Tpm();
        var c = tpm.Clock().clockInfo;
        Console.WriteLine($"  TPM clock={c.clock} reset_count={c.resetCount} restart_count={c.restartCount} safe={(c.safe != 0 ? "yes" : "no")}");
        if (File.Exists(P("ticket.json")))
        {
            var t = Ticket.From(JsonNode.Parse(File.ReadAllText(P("ticket.json"))).AsObject());
            var left = (t.ExpiryClock - (long)c.clock) / 1000;
            Console.WriteLine("  " + (left > 0 ? Config.T($"Ticket gültig, noch {left}s", $"ticket valid, {left}s left")
                                                : Config.T("Ticket abgelaufen", "ticket expired")));
        }
        else Console.WriteLine("  " + Config.T("kein Ticket", "no ticket"));
        return 0;
    }

    public static int EkFingerprint()
    {
        using var tpm = new Tpm();
        Console.WriteLine(Wire.Hex(Wire.Sha256(EkFingerprintSource(tpm))));
        return 0;
    }
}
