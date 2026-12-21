from __future__ import annotations

import re

from .colours import C, color

def show_help():
    print()
    W = 70
    print(color("╔" + "═" * W + "╗", C.CYAN))
    _hbox_row("Overlord — Help & Usage", W, C.BOLD + C.WHITE)
    print(color("╠" + "═" * W + "╣", C.CYAN))

    sections = [
        ("DESCRIPTION", [
            "Advanced SMB enumeration with null-session detection,",
            "user/group/share enumeration, password policy analysis,",
            "MITRE ATT&CK tagging, and multi-format export.",
            "Supports authenticated and unauthenticated scans.",
        ]),
        ("SCAN MODES", [
            "[1] Quick Scan    — connectivity + OS info + versions",
            "[2] Full Scan     — users · groups · shares · policy · sessions",
            "[3] Multi-Target  — CIDR range or IP list file",
            "[4] Compare Scans — diff two JSON reports",
            "[5] View Report   — browse saved reports",
            "[6] Settings      — credentials, mode, timeouts, filters",
        ]),
        ("SCAN PROFILES", [
            color("stealth   ", C.CYAN)   + "2 threads · 2s delay · no write test",
            color("balanced  ", C.YELLOW) + "4 threads · 0.5s delay · write test",
            color("aggressive", C.ORANGE) + "8 threads · 0.1s delay · full tests",
        ]),
        ("RISK SCORING", [
            color("CRITICAL  ≥70  ", C.RED)    + "Null session · Anonymous enum",
            color("HIGH      ≥50  ", C.ORANGE)  + "Guest access · SMBv1 · Weak policy",
            color("MEDIUM    ≥30  ", C.YELLOW)  + "No signing · Writable shares",
            color("LOW       <30  ", C.GREEN)   + "Informational findings",
        ]),
        ("OUTPUT FILES", [
            "overlord_<ip>_<ts>.json     — SIEM-ready full report",
            "overlord_<ip>_<ts>.html     — browser-viewable report",
            "overlord_<ip>_<ts>.txt      — plain text summary",
            "overlord_summary_<ts>.csv   — multi-target summary",
        ]),
        ("REQUIRED TOOLS", [
            "smbclient · rpcclient",
        ]),
        ("OPTIONAL TOOLS", [
            "nmblookup · nbtscan · nmap · enum4linux",
        ]),
    ]
    for title, lines in sections:
        hline = "  ┌─ " + title
        pad = W - len(hline)
        print(color("║", C.CYAN) + color(hline, C.YELLOW) +
              " " * max(pad, 0) + color("║", C.CYAN))
        for line in lines:
            raw  = re.sub(r'\033\[[0-9;]*m', '', line)
            raw2 = "  │  " + raw
            pad2 = W - len(raw2)
            print(color("║", C.CYAN) + "  │  " + line +
                  " " * max(pad2, 0) + color("║", C.CYAN))
        print(color("║", C.CYAN) + " " * W + color("║", C.CYAN))
    print(color("╚" + "═" * W + "╝", C.CYAN))
    print()

def _hbox_row(text: str, w: int, clr: str = C.WHITE):
    pad = w - len(text)
    print(color("║", C.CYAN) + color(f"  {text}" + " " * max(pad - 2, 0), clr) +
          color("║", C.CYAN))
