from __future__ import annotations

import os
import sys

class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;208m"
    UNDER   = "\033[4m"

_NO_COLOR = not sys.stdout.isatty() or os.environ.get("NO_COLOR")

def color(text: str, clr: str) -> str:
    if _NO_COLOR:
        return str(text)
    return clr + str(text) + C.RESET
