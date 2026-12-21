from __future__ import annotations

import platform
import sys

from .banner import banner
from .clock import now_str
from .colours import C, color
from .config import _CFG
from .constants import VERSION, WEBSITE
from .help_text import show_help
from .interactive import _get_log, module_compare_scans, module_full_scan, module_multi_target, module_quick_scan, module_settings, module_view_report
from .scanner import _check_tools
from .screen import clear, pause
from .ui import err

def main_menu():
    _check_tools()
    log = _get_log()
    log.info("Overlord %s started", VERSION)

    while True:
        clear()
        banner()
        print(color("  " + now_str() +
                    "   |   Mode: " + _CFG.mode +
                    "   |   Auth: " + (_CFG.username or "null session") +
                    "   |   " + platform.system(),
                    C.DIM))
        print()

        items = [
            ("1", "Quick Scan     ", "Connectivity · OS info · SMB versions",        C.GREEN),
            ("2", "Full Scan      ", "Users · groups · shares · policy",              C.CYAN),
            ("3", "Multi-Target   ", "CIDR range or IP list file",                    C.YELLOW),
            ("4", "Compare Scans  ", "Diff two JSON reports side-by-side",            C.BLUE),
            ("5", "View Report    ", "Browse saved JSON reports",                     C.MAGENTA),
            ("6", "Settings       ", "Credentials, mode, filters, output",            C.ORANGE),
        ]
        for num, name, desc, clr in items:
            print("  " + color(f"[{num}]", clr) + "  " +
                  color(name, C.WHITE) + " " +
                  color("─ " + desc, C.DIM))
        print()
        print(color("  [H]", C.YELLOW) + color("  Help          ", C.WHITE) +
              color("─ Scoring, modes, required tools", C.DIM))
        print(color("  [0]", C.RED) + color("  Exit", C.WHITE))
        print()
        print(color("─" * 72, C.CYAN))

        try:
            choice = input(color("\n  [»] Select option: ", C.YELLOW)).strip().upper()
        except (EOFError, KeyboardInterrupt):
            choice = "0"

        if   choice == "0":
            print(color(f"\n  [✔] Goodbye — {WEBSITE}  🦉\n", C.GREEN))
            log.info("Overlord exited cleanly")
            sys.exit(0)
        elif choice == "H": clear(); banner(); show_help(); pause()
        elif choice == "1": module_quick_scan();    pause()
        elif choice == "2": module_full_scan();     pause()
        elif choice == "3": module_multi_target();  pause()
        elif choice == "4": module_compare_scans(); pause()
        elif choice == "5": module_view_report();   pause()
        elif choice == "6": module_settings();      pause()
        else:
            err("Invalid option."); pause()
