from __future__ import annotations

import os

from .colours import C, color

def clear():
    os.system("cls" if os.name == "nt" else "clear")

def pause():
    input(color("\n  [↩] Press Enter to continue...", C.YELLOW))
