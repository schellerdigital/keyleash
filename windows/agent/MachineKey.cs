// Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
// Kurzlebige ASP.NET-Machine-Keys (SharePoint, IIS). Der keyleash-Server gibt die Schlüssel einer Farm
// nur an Mitglieder heraus, deren TPM gerade signieren darf – also mit gültigem Ticket und ohne Sperre.
// Gestohlene Schlüssel (ToolShell-Muster: ViewState fälschen) gelten damit nur bis zur nächsten Rotation.
//
//   webconfig  machineKey direkt in eine oder mehrere web.config schreiben (IIS/ASP.NET allgemein)
//   sharepoint Set-SPMachineKey -Local je Webanwendung (nur dieser Server; ein gesperrter Server
//              bekommt keine neuen Schlüssel und fällt aus dem gemeinsamen Takt)
using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;
using System.Xml;

namespace Keyleash;

sealed record MachineKeys(string Farm, long Epoch, string ValidationKey, string DecryptionKey, string Validation,
                          string Decryption, long ValidUntil, long RotateS);

static class MachineKey
{
    public static MachineKeys Fetch(string farm)
    {
        var meta = JsonNode.Parse(File.ReadAllText(Path.Combine(Config.StateDir, "agent.json"))).AsObject();
        var host = (string)meta["host"];
        var n = Server.Post("/mk/nonce", new { host });
        if (n.ContainsKey("error")) throw new Exception((string)n["error"]);
        var nonce = (string)n["nonce"];
        var msg = Encoding.UTF8.GetBytes($"keyleash-maschinenschluessel|{host}|{farm}|{nonce}");
        var sig = Agent.SignDigest(Wire.Sha256(msg));            // klappt nur mit gültigem Ticket
        var r = Server.Post("/mk/fetch", new
        {
            host, farm, nonce, sig = Wire.B64(sig),
            machine_cert = File.ReadAllText(Path.Combine(Config.StateDir, "cert.pem")),
        });
        if (r.ContainsKey("error")) throw new Exception((string)r["error"]);
        return new MachineKeys((string)r["farm"], (long)r["epoch"], (string)r["validation_key"], (string)r["decryption_key"],
            (string)r["validation"], (string)r["decryption"], (long)r["valid_until"], (long)r["rotate_s"]);
    }

    // ------------------------------------------------------------ web.config ---
    public static bool ApplyWebConfig(string path, MachineKeys k)
    {
        var doc = new XmlDocument { PreserveWhitespace = true };
        doc.Load(path);
        var root = doc.DocumentElement ?? throw new Exception("web.config: kein Wurzelelement");
        var sw = root.SelectSingleNode("system.web") as XmlElement;
        if (sw == null) { sw = doc.CreateElement("system.web"); root.AppendChild(sw); }
        var mk = sw.SelectSingleNode("machineKey") as XmlElement;
        if (mk == null) { mk = doc.CreateElement("machineKey"); sw.AppendChild(mk); }
        if (mk.GetAttribute("validationKey") == k.ValidationKey && mk.GetAttribute("decryptionKey") == k.DecryptionKey)
            return false;
        var orig = path + ".keyleash-orig";
        if (!File.Exists(orig)) { File.Copy(path, orig); Secure.Restrict(orig); }
        mk.SetAttribute("validationKey", k.ValidationKey);
        mk.SetAttribute("decryptionKey", k.DecryptionKey);
        mk.SetAttribute("validation", k.Validation);
        mk.SetAttribute("decryption", k.Decryption);
        var tmp = path + ".keyleash-tmp";
        using (var w = XmlWriter.Create(tmp, new XmlWriterSettings { Encoding = new UTF8Encoding(false), Indent = false }))
            doc.Save(w);
        File.Move(tmp, path, true);            // IIS lädt die Anwendung danach neu
        return true;
    }

    /// Fingerabdrücke der Machine Keys in den überwachten web.config-Dateien (für den Server-Abgleich).
    /// Dieselbe Formel wie der Server: SHA-256 über „VALIDATIONKEY|DECRYPTIONKEY“.
    public static Dictionary<string, string> Fingerprints()
    {
        var watch = Config.Get("KEYLEASH_MK_WATCH") ??
                    (Config.Get("KEYLEASH_MK_MODE") == "webconfig" ? Config.Get("KEYLEASH_MK_TARGET", "") : "");
        var farm = Config.Get("KEYLEASH_MK_FARM");
        var res = new Dictionary<string, string>();
        // erst melden, wenn keyleash die Schlüssel einmal gesetzt hat – vorher steht dort noch der alte Wert
        if (string.IsNullOrEmpty(farm) || !File.Exists(AppliedPath(farm))) return res;
        foreach (var path in watch.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            string vk = "", dk = "";
            try
            {
                var doc = new XmlDocument();
                doc.Load(path);
                if (doc.SelectSingleNode("/configuration/system.web/machineKey") is XmlElement mk)
                { vk = mk.GetAttribute("validationKey"); dk = mk.GetAttribute("decryptionKey"); }
            }
            catch { vk = "unlesbar"; }
            res[path] = Wire.Hex(Wire.Sha256(Encoding.UTF8.GetBytes($"{vk.ToUpperInvariant()}|{dk.ToUpperInvariant()}")));
        }
        return res;
    }

    // ------------------------------------------------------------ SharePoint ---
    // Schlüssel über Umgebungsvariablen an PowerShell, nicht über die Befehlszeile (Prozessliste).
    const string SpScript = @"
$ErrorActionPreference = 'Stop'
Add-PSSnapin Microsoft.SharePoint.PowerShell -ErrorAction SilentlyContinue
foreach ($url in $env:KL_WEBAPPS.Split(';')) {
  if ($url) { Set-SPMachineKey -WebApplication $url -ValidationKey $env:KL_VK -DecryptionKey $env:KL_DK -Local; ""ok $url"" }
}";

    public static void ApplySharePoint(string webApps, MachineKeys k)
    {
        if (!OperatingSystem.IsWindows()) throw new Exception(Config.T("SharePoint-Modus nur unter Windows", "SharePoint mode is Windows only"));
        var psi = new ProcessStartInfo("powershell.exe", "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command -")
        {
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false,
        };
        psi.Environment["KL_VK"] = k.ValidationKey;
        psi.Environment["KL_DK"] = k.DecryptionKey;
        psi.Environment["KL_WEBAPPS"] = webApps;
        using var p = Process.Start(psi);
        p.StandardInput.Write(SpScript);
        p.StandardInput.Close();
        var outp = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit();
        if (p.ExitCode != 0) throw new Exception("Set-SPMachineKey: " + outp.Trim());
    }

    // ------------------------------------------------------------ Ablauf ---
    static string AppliedPath(string farm) => Path.Combine(Config.StateDir, $"mk-{farm}.json");

    /// Holt die aktuellen Schlüssel und setzt sie, wenn sie neu sind. Gibt die Restzeit bis zur nächsten Rotation zurück.
    public static long Rotate(string farm, string mode, string target, bool quiet = false)
    {
        var k = Fetch(farm);
        long applied = -1;
        if (File.Exists(AppliedPath(farm)))
            applied = (long)JsonNode.Parse(File.ReadAllText(AppliedPath(farm)))["epoch"];
        var left = k.ValidUntil - DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (applied == k.Epoch)
        {
            if (!quiet) Agent.Info(Config.T($"Machine Key für '{farm}' aktuell (Periode {k.Epoch}, noch {left}s)",
                                            $"machine key for '{farm}' up to date (period {k.Epoch}, {left}s left)"));
            return left;
        }
        bool changed = mode != "webconfig";
        if (mode == "webconfig")
        {
            foreach (var path in target.Split(';', StringSplitOptions.RemoveEmptyEntries))
            {
                var c = ApplyWebConfig(path, k);
                changed |= c;
                if (!quiet || c) Agent.Ok((c ? Config.T("gesetzt: ", "applied: ") : Config.T("schon aktuell: ", "already current: ")) + path);
            }
        }
        else if (mode == "sharepoint") ApplySharePoint(target, k);
        else if (mode != "none") throw new Exception("KEYLEASH_MK_MODE: webconfig | sharepoint | none");
        File.WriteAllText(AppliedPath(farm), new JsonObject { ["epoch"] = k.Epoch, ["applied"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds() }.ToJsonString());
        if (changed)
            Agent.Ok(Config.T($"Machine Key für '{farm}' gesetzt (Periode {k.Epoch}, gültig noch {left}s)",
                              $"machine key for '{farm}' applied (period {k.Epoch}, valid for {left}s)"));
        return left;
    }
}
