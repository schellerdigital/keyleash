// Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
// Wächter der Code-Prüfung (gegen Code-Injection mit abgelegtem Code, CWE-94: Webshell, getauschte DLL,
// geändertes Skript).
//
// Der Wächter läuft als eigener Prozess (im Betrieb als Windows-Dienst unter SYSTEM, siehe WatchService.cs
// und install-watch-service.ps1), nicht in der Anwendung.
// Er bildet laufend die SHA-256-Liste der Code-Dateien der Anwendung und meldet sie, signiert mit seinem
// eigenen Schlüssel, an den keyleash-Server. Der Server gibt Tickets, Signaturen und Spaltenschlüssel nur
// heraus, solange die Liste der freigegebenen entspricht und der letzte Bericht frisch ist. Eingeschleuster
// Code in der Anwendung kann den Bericht nicht fälschen: Den Schlüssel des Wächters darf er nicht lesen.
//
//   keyleash-sqlae watch-init [--host NAME]                       Schlüssel des Wächters, öffentlichen Teil ausgeben
//   keyleash-sqlae watch --paths DIR[;DIR] [--interval S] [--once]
//   keyleash-sqlae watch --service --paths DIR[;DIR] ...          als Windows-Dienst (vom Dienst-Manager gestartet)
//
// KEYLEASH_WATCH_DIR (Standard %ProgramData%\keyleash\watch), KEYLEASH_CODE_PATTERNS (Dateimuster, ;-getrennt).
using System.Security.Cryptography;
using System.Text;

namespace Keyleash.SqlAe;

static class Watcher
{
    const string DefaultPatterns = "*.exe;*.dll;*.aspx;*.ashx;*.asmx;*.asax;*.ascx;*.cshtml;*.master;*.php;*.phtml;*.jsp;" +
                                   "*.ps1;*.psm1;*.bat;*.cmd;*.vbs;*.js;*.py;*.config";

    internal static string Dir
    {
        get
        {
            var d = Config.Get("KEYLEASH_WATCH_DIR") ?? Path.Combine(Config.BaseDir, "watch");
            if (!Directory.Exists(d)) { Directory.CreateDirectory(d); Secure.RestrictDir(d); }
            return d;
        }
    }

    static string KeyPath => Path.Combine(Dir, "watch.key");

    static string HostName(string given)
    {
        if (!string.IsNullOrWhiteSpace(given)) return given.Trim();
        var f = Path.Combine(Dir, "host");
        if (File.Exists(f)) return File.ReadAllText(f).Trim();
        var r = Path.Combine(Config.Get("KEYLEASH_REMOTE_DIR") ?? Path.Combine(Config.BaseDir, "remote"), "host");
        if (File.Exists(r)) return File.ReadAllText(r).Trim();
        return Config.HostId;
    }

    public static int Init(string host)
    {
        host = HostName(host);
        File.WriteAllText(Path.Combine(Dir, "host"), host + "\n");
        var pem = RemoteClient.EnsureKey(KeyPath);
        File.WriteAllText(Path.Combine(Dir, "watch_pub.pem"), pem);
        Agent.Ok(Config.T("Schlüssel des Wächters bereit: ", "watcher key ready: ") + Path.Combine(Dir, "watch_pub.pem"));
        Console.Write(pem);
        Agent.Info(Config.T("Auf dem keyleash-Server eintragen (als Administrator):", "Register on the keyleash server (as administrator):"));
        Console.WriteLine($"    Windows: & \"C:\\Program Files\\keyleash-server\\keyleash-admin.cmd\" code-register {host} watch_pub.pem");
        Console.WriteLine($"    Linux:   python3 deploy/keyleash-admin.py code-register {host} watch_pub.pem");
        return 0;
    }

    /// Kanonische Liste: je Datei "sha256␠␠Pfad", nach Pfad sortiert (ordinal), Zeilenende \n.
    static string Manifest(string[] roots, string[] patterns)
    {
        var files = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var root in roots)
        {
            if (!Directory.Exists(root)) throw new DirectoryNotFoundException(root);
            foreach (var pat in patterns)
                foreach (var f in Directory.EnumerateFiles(root, pat, SearchOption.AllDirectories))
                {
                    var full = Path.GetFullPath(f);
                    if (files.ContainsKey(full)) continue;
                    try
                    {
                        using var fs = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                        files[full] = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
                    }
                    catch (IOException) { files[full] = "unlesbar"; }          // gesperrt: zählt als Änderung
                    catch (UnauthorizedAccessException) { files[full] = "unlesbar"; }
                }
        }
        var sb = new StringBuilder();
        foreach (var (p, h) in files) sb.Append(h).Append("  ").Append(p).Append('\n');
        return sb.ToString();
    }

    // ---- Ereignisse für das Windows-Ereignisprotokoll (nur Zustandswechsel, kein Eintrag je Bericht) ----
    public enum Level { Info, Warning, Error }
    /// Wird vom Dienst gesetzt (WatchService → Protokoll "keyleash", Quelle "keyleash-watch").
    public static Action<int, Level, string> Event;
    static bool? lastMatch;
    static string lastOkManifest;
    static readonly Dictionary<string, DateTime> lastProblem = new();

    static void Emit(int id, Level lv, string msg)
    {
        try { Event?.Invoke(id, lv, msg); } catch { /* Zusatz: nie den Wächter aufhalten */ }
    }

    /// Fehler nicht bei jedem Bericht erneut eintragen: gleicher Text höchstens alle 10 Minuten.
    static void Problem(int id, string msg)
    {
        var now = DateTime.UtcNow;
        if (lastProblem.TryGetValue(msg, out var t) && now - t < TimeSpan.FromMinutes(10)) return;
        lastProblem[msg] = now;
        Emit(id, Level.Error, msg);
    }

    static Dictionary<string, string> Parse(string manifest) =>
        manifest.Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Select(l => { var i = l.IndexOf("  ", StringComparison.Ordinal); return (h: l[..i], p: l[(i + 2)..]); })
                .ToDictionary(x => x.p, x => x.h, StringComparer.Ordinal);

    static string Diff(string before, string now)
    {
        if (before == null) return "";
        var a = Parse(before); var b = Parse(now);
        var sb = new StringBuilder();
        void Part(string title, IEnumerable<string> files)
        {
            var l = files.ToList();
            if (l.Count == 0) return;
            sb.Append("\r\n").Append(title).Append(":\r\n");
            foreach (var f in l.Take(50)) sb.Append("  ").Append(f).Append("\r\n");
            if (l.Count > 50) sb.Append($"  … (+{l.Count - 50})\r\n");
        }
        Part(Config.T("neu", "new"), b.Keys.Where(k => !a.ContainsKey(k)));
        Part(Config.T("geändert", "modified"), b.Keys.Where(k => a.TryGetValue(k, out var h) && h != b[k]));
        Part(Config.T("entfernt", "removed"), a.Keys.Where(k => !b.ContainsKey(k)));
        return sb.ToString();
    }

    static bool Report(string host, string manifest, bool quiet)
    {
        var ts = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var mhash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(manifest))).ToLowerInvariant();
        var sig = RemoteClient.SignWith(KeyPath, $"keyleash-code|{host}|{ts}|{mhash}");
        var r = Server.Post("/code/report", new { host, ts, manifest, sig });
        var stamp = DateTime.Now.ToString("HH:mm:ss");
        if (r.ContainsKey("error"))
        {
            Agent.Bad($"[{stamp}] " + Config.T("Bericht abgelehnt: ", "report refused: ") + r["error"]);
            Problem(520, Config.T($"Der keyleash-Server lehnt den Bericht des Wächters für '{host}' ab: ", $"The keyleash server refuses the watcher report for '{host}': ") + r["error"]);
            return false;
        }
        var match = (bool)r["match"];
        var files = r["files"];
        if (!quiet || !match)
            Console.WriteLine($"  [{stamp}] " + (match ? Config.T("Code unverändert", "code unchanged") : Config.T("CODE VERÄNDERT – Schlüssel gesperrt", "CODE CHANGED – keys locked"))
                              + $" ({files} " + Config.T("Dateien", "files") + ")");
        if (match && lastMatch != true)
        {
            if (lastMatch == false)
                Emit(512, Level.Warning, Config.T($"Code von '{host}' entspricht wieder der Freigabe – Schlüssel wieder verfügbar ({files} Dateien).",
                                                  $"Code of '{host}' matches the approved state again – keys available again ({files} files)."));
            else
                Emit(510, Level.Info, Config.T($"Code von '{host}' entspricht der Freigabe ({files} Dateien).", $"Code of '{host}' matches the approved state ({files} files)."));
        }
        else if (!match && (lastMatch != false || manifest != lastBadManifest))
        {
            Emit(511, Level.Error, Config.T($"CODE VERÄNDERT auf '{host}' – der keyleash-Server gibt keine Schlüssel mehr heraus.",
                                            $"CODE CHANGED on '{host}' – the keyleash server no longer releases keys.")
                                   + Diff(lastOkManifest, manifest));
            lastBadManifest = manifest;
        }
        if (match) lastOkManifest = manifest;
        lastMatch = match;
        lastProblem.Clear();                                             // nach Erholung Fehler wieder eintragen
        return match;
    }
    static string lastBadManifest;

    public static int Run(string paths, string host, int interval, bool once, WaitHandle stop = null)
    {
        if (string.IsNullOrWhiteSpace(paths)) throw new ArgumentException("--paths");
        if (!File.Exists(KeyPath)) throw new Exception(Config.T("kein Schlüssel – zuerst: keyleash-sqlae watch-init", "no key – first: keyleash-sqlae watch-init"));
        host = HostName(host);
        var roots = paths.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(Path.GetFullPath).ToArray();
        var patterns = Config.Get("KEYLEASH_CODE_PATTERNS", DefaultPatterns).Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (once) return Report(host, Manifest(roots, patterns), false) ? 0 : 3;

        Agent.Info(Config.T($"Wächter für '{host}': {string.Join(", ", roots)} (alle {interval}s und sofort bei Änderungen)",
                            $"watcher for '{host}': {string.Join(", ", roots)} (every {interval}s and immediately on changes)"));
        using var changed = new AutoResetEvent(false);
        var watchers = roots.Select(r =>
        {
            var w = new FileSystemWatcher(r) { IncludeSubdirectories = true, EnableRaisingEvents = true };
            FileSystemEventHandler h = (_, _) => changed.Set();
            w.Created += h; w.Changed += h; w.Deleted += h; w.Renamed += (_, _) => changed.Set();
            return w;
        }).ToList();
        string last = null;
        var waits = stop == null ? new WaitHandle[] { changed } : new WaitHandle[] { changed, stop };
        while (true)
        {
            try
            {
                var m = Manifest(roots, patterns);
                Report(host, m, quiet: m == last);
                last = m;
            }
            catch (Exception e)
            {
                Agent.Bad($"[{DateTime.Now:HH:mm:ss}] " + ErrorText.Short(e));
                Problem(521, Config.T("Wächter: Bericht nicht möglich – ", "watcher: cannot report – ") + ErrorText.Short(e)
                             + Config.T(" (der Server sperrt nach KEYLEASH_CODE_MAX_AGE Sekunden)", " (the server locks after KEYLEASH_CODE_MAX_AGE seconds)"));
            }
            var w = WaitHandle.WaitAny(waits, TimeSpan.FromSeconds(interval));
            if (w == 1) break;                                           // Dienst wird beendet
            if (w == 0) Thread.Sleep(300);                               // Schreibvorgang abschließen lassen
        }
        foreach (var fw in watchers) fw.Dispose();
        Agent.Info(Config.T("Wächter beendet", "watcher stopped"));
        return 0;
    }
}
