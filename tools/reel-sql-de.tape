# Copyright (c) 2026 Christian Scheller · keyleash · SPDX-License-Identifier: AGPL-3.0-or-later
# keyleash – Video: SQL Server Always Encrypted ohne TPM (vhs, https://github.com/charmbracelet/vhs)
# Vorher einmal: KEYLEASH_SQL="Server=…;Database=keyleash_reel;…" demos/reel-sql.sh prep
# Aufruf aus dem Lab-Verzeichnis:  vhs tools/reel-sql.tape        -> keyleash-reel-sql-de.mp4
# (deutsche Fassung dieser Datei)

Output keyleash-reel-sql-de.mp4

Set Shell "bash"
Set FontSize 22
Set Width 1280
Set Height 640
Set Padding 28
Set TypingSpeed 35ms
Set Framerate 30
Set WindowBar Colorful
Set BorderRadius 8

Env KEYLEASH_LANG "de"
Env PS1 "$ "

Hide
Type "demos/reel-sql.sh prep >/tmp/keyleash-reel-sql-prep.log 2>&1 || exit; clear; demos/reel-sql.sh title"
Enter
Wait@120s /\$\s*$/
Show

Sleep 3s

Type "demos/reel-sql.sh 1"
Enter
Wait@30s /\$\s*$/
Sleep 6s

Type "demos/reel-sql.sh 2"
Enter
Wait@30s /\$\s*$/
Sleep 7s

Type "clear"
Enter
Type "demos/reel-sql.sh 3"
Enter
Wait@30s /\$\s*$/
Sleep 6s

Type "demos/reel-sql.sh 4"
Enter
Wait@30s /\$\s*$/
Sleep 6s

Type "demos/reel-sql.sh siem"
Enter
Wait@30s /\$\s*$/
Sleep 6s
Sleep 2s
