// Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
// keyleash-agent für Windows (und zum Testen gegen swtpm unter Linux).
//
//   keyleash-agent enroll                    Aufnahme: EK/AK, Maschinenschlüssel im TPM, Zertifikat
//   keyleash-agent renew [--ttl N]           Quote, Ticket holen
//   keyleash-agent sign DATEI -o DATEI.sig   mit dem Maschinenschlüssel signieren (nur mit Ticket)
//   keyleash-agent machinekey FARM [--webconfig PFAD[;PFAD]] [--sharepoint URL[;URL]]
//                                            kurzlebige ASP.NET-Machine-Keys holen und setzen
//   keyleash-agent run                       Dauerbetrieb: Tickets erneuern, Machine Keys rotieren
//                                            (Einstellungen KEYLEASH_MK_FARM, _MODE, _TARGET)
//   keyleash-agent ae-key NAME               Spalten-Hauptschlüssel (Always Encrypted) im TPM anlegen
//   keyleash-agent ae-list                   Spalten-Hauptschlüssel auflisten
//   keyleash-agent status | ekfp | version
using System.Reflection;

namespace Keyleash;

static class Program
{
    static int Main(string[] args)
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        Config.Load();
        var cmd = args.Length > 0 ? args[0] : "help";
        string Opt(string name) { var i = Array.IndexOf(args, name); return i >= 0 && i + 1 < args.Length ? args[i + 1] : null; }
        try
        {
            switch (cmd)
            {
                case "enroll": return Agent.Enroll();
                case "renew": return Agent.Renew(false, int.TryParse(Opt("--ttl"), out var ttl) ? ttl : 0) != null ? 0 : 1;
                case "sign":
                    if (args.Length < 2) return Usage();
                    return Agent.Sign(args[1], Opt("-o") ?? args[1] + ".sig");
                case "machinekey":
                {
                    if (args.Length < 2) return Usage();
                    string mode = "none", target = "";
                    if (Opt("--webconfig") is string wc) { mode = "webconfig"; target = wc; }
                    if (Opt("--sharepoint") is string sp) { mode = "sharepoint"; target = sp; }
                    MachineKey.Rotate(args[1], mode, target);
                    return 0;
                }
                case "ae-key":
                    if (args.Length < 2) return Usage();
                    return AeKey.Create(args[1]);
                case "ae-list": return AeKey.List();
                case "run": return Run();
                case "status": return Agent.Status();
                case "ekfp": return Agent.EkFingerprint();
                case "version":
                    Console.WriteLine("keyleash-agent " + Assembly.GetExecutingAssembly().GetName().Version);
                    return 0;
                default: return Usage();
            }
        }
        catch (Exception e)
        {
            Agent.Bad(ErrorText.Short(e));
            return 1;
        }
    }

    /// Dauerbetrieb (geplante Aufgabe beim Systemstart, als SYSTEM).
    static int Run()
    {
        var farm = Config.Get("KEYLEASH_MK_FARM");
        var mode = Config.Get("KEYLEASH_MK_MODE", "none");
        var target = Config.Get("KEYLEASH_MK_TARGET", "");
        long nextTicket = 0, nextKey = 0;
        while (true)
        {
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            string Stamp() => DateTime.Now.ToString("HH:mm:ss");
            if (now >= nextTicket)
            {
                var t = Agent.Renew(quiet: true);
                Console.WriteLine($"[{Stamp()}] " + (t != null ? Config.T("Ticket erneuert", "ticket renewed") : Config.T("Erneuerung fehlgeschlagen", "renewal failed")));
                nextTicket = now + Math.Max(5, (t?.Ttl ?? long.Parse(Config.Get("KEYLEASH_TTL", "600"))) / 4);
                if (t == null) nextKey = 0;   // ohne Ticket gibt es auch keine neuen Schlüssel
            }
            if (!string.IsNullOrEmpty(farm) && now >= nextKey)
            {
                try
                {
                    var left = MachineKey.Rotate(farm, mode, target, quiet: true);
                    nextKey = now + Math.Max(1, left) + Random.Shared.Next(1, 4);   // knapp nach dem Wechsel
                }
                catch (Exception e)
                {
                    Console.WriteLine($"[{Stamp()}] " + Config.T("Machine Key: ", "machine key: ") + e.Message);
                    nextKey = now + 30;
                }
            }
            Thread.Sleep(1000);
        }
    }

    static int Usage()
    {
        var src = typeof(Program).Assembly.GetName().Name;
        Console.WriteLine($@"{src} enroll | renew [--ttl N] | sign FILE [-o OUT] | machinekey FARM [--webconfig PATH] [--sharepoint URL] | ae-key NAME | ae-list | run | status | ekfp | version");
        return 2;
    }
}
