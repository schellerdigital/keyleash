// Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
// Wächter der Code-Prüfung als Windows-Dienst "keyleash-watch".
//
// Der Dienst-Manager startet:  keyleash-sqlae.exe watch --service --paths DIR[;DIR] [--host NAME] [--interval S]
// Einrichten, ändern, entfernen: install-watch-service.ps1 (als Administrator).
//
// Ausgaben gehen nach %ProgramData%\keyleash\watch\watch.log (bei 1 MB wird nach watch.log.1 rotiert).
// Zusätzlich ins Windows-Ereignisprotokoll "keyleash" (Anwendungs- und Dienstprotokolle), Quelle "keyleash-watch",
// nur Zustandswechsel: 500 Dienst gestartet, 501 beendet, 510 Code wie freigegeben, 511 CODE VERÄNDERT (mit Dateien),
// 512 wieder wie freigegeben, 520 Bericht vom Server abgelehnt, 521 Bericht nicht möglich, 530 Dienst mit Fehler beendet.
// Die Quelle legt install-watch-service.ps1 an; fehlt sie, bleibt es bei der Logdatei. KEYLEASH_EVENTLOG=0 schaltet ab.
// Fällt der Dienst aus, meldet er nichts mehr; der Server sperrt nach KEYLEASH_CODE_MAX_AGE Sekunden
// (code_bericht_fehlt). Ein Ausfall lässt also nichts durch, er sperrt.
using System.Diagnostics;
using System.ServiceProcess;
using Microsoft.Win32;
using System.Text;

namespace Keyleash.SqlAe;

sealed class WatchService : ServiceBase
{
    public const string Name = "keyleash-watch";
    readonly string paths, host;
    readonly int interval;
    readonly ManualResetEvent stop = new(false);
    Thread worker;

    WatchService(string paths, string host, int interval)
    {
        ServiceName = Name;
        CanStop = true;
        CanShutdown = true;
        this.paths = paths; this.host = host; this.interval = interval;
    }

    public static int RunAsService(string paths, string host, int interval)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("--service: Windows");
        LogFile.Attach(Path.Combine(Watcher.Dir, "watch.log"));
        EventLogSink.Attach();
        var svc = new WatchService(paths, host, interval);
        Run(svc);
        return svc.ExitCode;
    }

    protected override void OnStart(string[] args)
    {
        Console.WriteLine($"=== {DateTime.Now:yyyy-MM-dd HH:mm:ss} " + Config.T("Dienst gestartet", "service started"));
        EventLogSink.Write(500, Watcher.Level.Info, Config.T($"keyleash-Wächter gestartet: {paths} (Intervall {interval} s)",
                                                             $"keyleash watcher started: {paths} (interval {interval} s)"));
        worker = new Thread(() =>
        {
            try { Watcher.Run(paths, host, interval, once: false, stop: stop); }
            catch (Exception e)
            {
                // z. B. kein Schlüssel oder Ordner fehlt: mit Fehler beenden, damit die Wiederherstellung greift
                Agent.Bad(ErrorText.Short(e));
                EventLogSink.Write(530, Watcher.Level.Error, Config.T("keyleash-Wächter mit Fehler beendet: ", "keyleash watcher stopped with an error: ")
                                                             + ErrorText.Short(e));
                ExitCode = 1;
                if (!stop.WaitOne(0)) Stop();
            }
        }) { IsBackground = true, Name = "keyleash-watch" };
        worker.Start();
    }

    protected override void OnStop()
    {
        stop.Set();
        worker?.Join(TimeSpan.FromSeconds(15));
        Console.WriteLine($"=== {DateTime.Now:yyyy-MM-dd HH:mm:ss} " + Config.T("Dienst beendet", "service stopped"));
        if (ExitCode == 0)
            EventLogSink.Write(501, Watcher.Level.Info, Config.T("keyleash-Wächter beendet – ohne Berichte sperrt der Server nach KEYLEASH_CODE_MAX_AGE Sekunden",
                                                                 "keyleash watcher stopped – without reports the server locks after KEYLEASH_CODE_MAX_AGE seconds"));
    }

    protected override void OnShutdown() => OnStop();
}

/// Windows-Ereignisprotokoll "keyleash", Quelle "keyleash-watch" (nur wenn die Quelle eingerichtet ist).
static class EventLogSink
{
    public const string Log = "keyleash", Source = "keyleash-watch";
    static bool on;

    public static void Attach()
    {
        if (!OperatingSystem.IsWindows() || Config.Get("KEYLEASH_EVENTLOG", "1") == "0") return;
        using var k = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\EventLog\{Log}\{Source}");
        if (k == null)
        {
            Agent.Info(Config.T($"Ereignisprotokoll '{Log}'/'{Source}' nicht eingerichtet (install-watch-service.ps1) – nur Logdatei",
                                $"event log '{Log}'/'{Source}' not set up (install-watch-service.ps1) – log file only"));
            return;
        }
        on = true;
        Watcher.Event = Write;
    }

    public static void Write(int id, Watcher.Level lv, string msg)
    {
        if (!on || !OperatingSystem.IsWindows()) return;
        var type = lv switch { Watcher.Level.Error => EventLogEntryType.Error, Watcher.Level.Warning => EventLogEntryType.Warning, _ => EventLogEntryType.Information };
        try { EventLog.WriteEntry(Source, msg.Length > 31000 ? msg[..31000] : msg, type, id); }
        catch (Exception e) { Console.WriteLine("  ! " + Config.T("Ereignisprotokoll: ", "event log: ") + e.Message); }
    }
}

/// Konsole -> Datei mit Zeitstempel je Zeile, einfache Rotation.
sealed class LogFile : TextWriter
{
    const long MaxBytes = 1 << 20;
    readonly string path;
    readonly object gate = new();
    StreamWriter w;
    readonly StringBuilder line = new();

    LogFile(string path) { this.path = path; Open(); }
    public override Encoding Encoding => Encoding.UTF8;

    public static void Attach(string path)
    {
        var lf = new LogFile(path);
        Console.SetOut(lf);
        Console.SetError(lf);
    }

    void Open() => w = new StreamWriter(new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read), new UTF8Encoding(false)) { AutoFlush = true };

    public override void Write(char c)
    {
        lock (gate)
        {
            if (c == '\r') return;
            if (c != '\n') { line.Append(c); return; }
            if (w.BaseStream.Length > MaxBytes)
            {
                w.Dispose();
                File.Move(path, path + ".1", overwrite: true);
                Open();
            }
            w.Write(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss "));
            w.Write(line.ToString());
            w.Write('\n');
            line.Clear();
        }
    }

    public override void Write(string s) { if (s != null) foreach (var c in s) Write(c); }
}
