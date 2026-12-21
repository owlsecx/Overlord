from __future__ import annotations

from .colours import C, color
from .constants import DEVELOPER, VERSION, WEBSITE

def banner():
    print(color(r"""
  ██████╗ ██╗   ██╗███████╗██████╗ ██╗      ██████╗ ██████╗ ██████╗
 ██╔═══██╗██║   ██║██╔════╝██╔══██╗██║     ██╔═══██╗██╔══██╗██╔══██╗
 ██║   ██║██║   ██║█████╗  ██████╔╝██║     ██║   ██║██████╔╝██║  ██║
 ██║   ██║╚██╗ ██╔╝██╔══╝  ██╔══██╗██║     ██║   ██║██╔══██╗██║  ██║
 ╚██████╔╝ ╚████╔╝ ███████╗██║  ██║███████╗╚██████╔╝██║  ██║██████╔╝
  ╚═════╝   ╚═══╝  ╚══════╝╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═╝  ╚═╝╚═════╝
""", C.CYAN))
    print(color(f"   Advanced SMB Enumeration & Analysis Framework  {VERSION}", C.MAGENTA))
    print(color("   Risk Scoring · MITRE ATT&CK · SIEM-Ready · Multi-target · HTML/JSON/CSV", C.WHITE))
    print()
    print(color("   Developer : ", C.DIM + C.WHITE) + color(DEVELOPER, C.CYAN) +
          color("   |   Website : ", C.DIM + C.WHITE) + color(WEBSITE, C.CYAN))
    print(color("─" * 72, C.CYAN))
    print()
