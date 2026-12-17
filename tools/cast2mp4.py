#!/usr/bin/env python3
# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
"""Aus einer Terminal-Aufnahme (asciicast v2, z. B. von demo-sql.ps1 -Record) ein Video machen.

  cast2mp4.py AUFNAHME.cast -o REEL.mp4 [--scene-hold 4] [--max-gap 1.2] [--size 1280x640] [--font-size 22]

Darstellung wie die übrigen keyleash-Reels (dunkles Fenster, Fensterleiste). Jede Szene ("── …")
beginnt auf einem leeren Bildschirm. Wartezeiten der echten Vorführung werden gekürzt (--max-gap),
vor jedem Szenenwechsel bleibt das Bild --scene-hold Sekunden stehen. Braucht Pillow und ffmpeg.

Turn a terminal recording (asciicast v2) into an MP4 reel. Each scene starts on a clear screen;
idle time is shortened, each scene is held before the next. Requires Pillow and ffmpeg.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

from PIL import Image, ImageDraw, ImageFont

BG, FG, BAR = (23, 23, 23), (221, 221, 221), (23, 23, 23)
COLORS = {30: (40, 40, 40), 31: (237, 86, 123), 32: (59, 195, 104), 33: (221, 221, 120), 34: (110, 140, 240),
          35: (200, 120, 220), 36: (0, 230, 240), 37: (221, 221, 221)}
for k in list(COLORS):
    COLORS[k + 60] = COLORS[k]
SGR = re.compile(r"\x1b\[([0-9;]*)m")
OTHER_ESC = re.compile(r"\x1b\[[0-9;?]*[A-Za-ln-z]")

FONT_CANDIDATES = [
    ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"),
    ("C:/Windows/Fonts/consola.ttf", "C:/Windows/Fonts/consolab.ttf"),
    ("/System/Library/Fonts/Menlo.ttc", "/System/Library/Fonts/Menlo.ttc"),
]


def fonts(size, path=None):
    pairs = [(path, path)] if path else FONT_CANDIDATES
    for reg, bold in pairs:
        if reg and os.path.exists(reg):
            return ImageFont.truetype(reg, size), ImageFont.truetype(bold if os.path.exists(bold) else reg, size)
    sys.exit("keine Monospace-Schrift gefunden (--font PFAD) / no monospace font found")


def fix_mojibake(s):
    """UTF-8, das unterwegs als Windows-1252 gelesen wurde ("âœ”" statt "✔", "Ã¼" statt "ü"), reparieren."""
    if not any(c in s for c in "âÃÂ"):
        return s
    try:
        return s.encode("cp1252").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return s


def parse_line(text, style):
    """Text mit ANSI-Farben -> [(abschnitt, (farbe, fett))]; style wird über Zeilen fortgeführt."""
    out, pos = [], 0
    text = OTHER_ESC.sub("", text)
    for m in SGR.finditer(text):
        if m.start() > pos:
            out.append((text[pos:m.start()], style))
        codes = [int(c) for c in m.group(1).split(";") if c] or [0]
        col, bold = style
        for c in codes:
            if c == 0:
                col, bold = FG, False
            elif c == 1:
                bold = True
            elif c == 22:
                bold = False
            elif c in COLORS:
                col = COLORS[c]
            elif c == 39:
                col = FG
        style = (col, bold)
        pos = m.end()
    if pos < len(text):
        out.append((text[pos:], style))
    return out, style


def wrap(segments, cols, indent=6):
    """Eine logische Zeile an Wortgrenzen in Bildschirmzeilen zu höchstens cols Zeichen teilen;
    Folgezeilen werden eingerückt. Überlange Wörter werden hart getrennt."""
    tokens = []
    for txt, st in segments:
        for w in re.findall(r"\S+\s*|\s+", txt):
            tokens.append((w, st))
    rows, cur, n = [], [], 0
    for w, st in tokens:
        while w:
            if n + len(w.rstrip()) <= cols:
                cur.append((w, st)); n += len(w)
                w = ""
            elif n > indent and len(w.rstrip()) <= cols - indent:      # umbrechen, Wort in die nächste Zeile
                rows.append(cur); cur, n = [(" " * indent, st)], indent
                w = w.lstrip() if not w.strip() == "" else ""
            else:                                                     # Wort passt nie: hart trennen
                room = max(1, cols - n)
                cur.append((w[:room], st)); n += room
                w = w[room:]
                rows.append(cur); cur, n = [(" " * indent, st)], indent
    rows.append(cur)
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cast")
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--size", default="1280x640")
    ap.add_argument("--font-size", type=int, default=22)
    ap.add_argument("--font")
    ap.add_argument("--max-gap", type=float, default=1.2, help="längste Pause zwischen Ausgaben (s)")
    ap.add_argument("--scene-hold", type=float, default=4.0, help="Standzeit am Ende jeder Szene (s)")
    ap.add_argument("--start-hold", type=float, default=2.5)
    ap.add_argument("--end-hold", type=float, default=6.0)
    ap.add_argument("--scene-prefix", default="── ")
    ap.add_argument("--skip-until", default="", help="erst ab der ersten Zeile mit diesem Text beginnen")
    a = ap.parse_args()
    if not shutil.which("ffmpeg"):
        sys.exit("ffmpeg fehlt / ffmpeg missing")

    W, H = (int(x) for x in a.size.lower().split("x"))
    font, bold = fonts(a.font_size, a.font)
    cw = font.getlength("M")
    lh = int(a.font_size * 1.32)
    pad, top = 28, 56
    cols = int((W - 2 * pad) // cw)
    rows_max = int((H - top - pad) // lh)

    # Ereignisse lesen und in logische Zeilen mit Zeitstempel zerlegen
    with open(a.cast, encoding="utf-8-sig") as f:
        json.loads(f.readline())
        events = [json.loads(l) for l in f if l.strip()]
    lines, buf, t_last = [], "", 0.0
    for t, kind, data in events:
        if kind != "o":
            continue
        buf += data.replace("\r\n", "\n").replace("\r", "")
        while "\n" in buf:
            ln, buf = buf.split("\n", 1)
            lines.append((t, fix_mojibake(ln)))
        t_last = t
    if buf:
        lines.append((t_last, buf))
    if a.skip_until:
        idx = next((i for i, (_, l) in enumerate(lines) if a.skip_until in l), 0)
        lines = lines[idx:]
    if not lines:
        sys.exit("leere Aufnahme / empty recording")

    def plain(l):
        return SGR.sub("", OTHER_ESC.sub("", l))

    # Bildfolge: nach jeder Zeile ein Bild; Dauer = gekürzte Pause bis zur nächsten Zeile
    tmp = tempfile.mkdtemp(prefix="cast2mp4-")
    try:
        screen, style, frames, scene_first = [], (FG, False), [], 0
        for i, (t, ln) in enumerate(lines):
            new_scene = plain(ln).startswith(a.scene_prefix)
            if new_scene:
                if frames:                                    # Szenenende: stehen lassen
                    frames[-1][1] = max(frames[-1][1], a.scene_hold)
                screen = []
                scene_first = len(frames)                     # nicht in Bilder der alten Szene zusammenfassen
            segs, style = parse_line(ln, style)
            screen.extend(wrap(segs, cols))
            screen = screen[-rows_max:]
            nxt = lines[i + 1][0] if i + 1 < len(lines) else None
            dur = a.end_hold if nxt is None else min(max(nxt - t, 0.0), a.max_gap)
            if i == 0:
                dur = max(dur, a.start_hold)
            if dur < 0.04 and nxt is not None:               # zusammenfassen: kein eigenes Bild
                if len(frames) > scene_first and not new_scene:
                    frames[-1][0] = [r[:] for r in screen]
                    continue
            frames.append([[r[:] for r in screen], dur])

        listing = []
        for n, (scr, dur) in enumerate(frames):
            img = Image.new("RGB", (W, H), BG)
            d = ImageDraw.Draw(img)
            for k, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):   # Fensterleiste
                d.ellipse((16 + k * 18, 14, 26 + k * 18, 24), fill=c)
            y = top
            for row in scr:
                x = pad
                for txt, (col, b) in row:
                    d.text((x, y), txt, font=bold if b else font, fill=col)
                    x += cw * len(txt)
                y += lh
            p = os.path.join(tmp, f"f{n:04d}.png")
            img.save(p)
            listing.append(f"file '{p}'\nduration {max(dur, 0.04):.3f}\n")
        listing.append(f"file '{os.path.join(tmp, f'f{len(frames) - 1:04d}.png')}'\n")   # concat: letztes Bild
        lst = os.path.join(tmp, "list.txt")
        with open(lst, "w") as f:
            f.writelines(listing)
        subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "concat", "-safe", "0", "-i", lst,
                        "-vf", "fps=30,format=yuv420p", "-c:v", "libx264", "-movflags", "+faststart", a.output],
                       check=True)
        total = sum(d for _, d in frames)
        print(f"✔ {a.output} ({len(frames)} Bilder, {total:.0f} s)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
