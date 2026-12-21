from __future__ import annotations

from typing import Any, Optional

from .colours import C, color

def print_header(title: str):
    print()
    print(color("─" * 72, C.CYAN))
    print(color("  " + title, C.BOLD + C.CYAN))
    print(color("─" * 72, C.CYAN))

def section(title: str):
    print()
    print(color("  ┌─ " + title, C.YELLOW + C.BOLD))

def row(key: str, val: Any, width: int = 26, val_color: Optional[str] = None):
    vc  = val_color or C.WHITE
    pad = width - len(str(key))
    print("  " + color("│", C.YELLOW) + "  " +
          color(str(key) + ":" + " " * max(pad, 1), C.CYAN) +
          color(str(val), vc))

def ok(msg: str):
    print("  " + color("[✔]", C.GREEN) + "  " + color(msg, C.WHITE))

def err(msg: str):
    print("  " + color("[✘]", C.RED) + "  " + color(msg, C.RED))

def warn(msg: str):
    print("  " + color("[!]", C.ORANGE) + "  " + color(msg, C.YELLOW))

def nfo(msg: str):
    print("  " + color("[*]", C.CYAN) + "  " + color(msg, C.DIM + C.WHITE))

def dbg(msg: str, flag: bool = False):
    if flag:
        print("  " + color("[D]", C.DIM) + "  " + color(msg, C.DIM))
