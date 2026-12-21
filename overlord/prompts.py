from __future__ import annotations

from typing import List

from .colours import C, color

def _prompt(label: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    try:
        val = input(color("  [»] ", C.YELLOW) +
                    color(f"{label}{hint}: ", C.WHITE)).strip()
    except (EOFError, KeyboardInterrupt):
        print(); return default
    return val if val else default

def _prompt_int(label: str, default: int) -> int:
    raw = _prompt(label, str(default))
    try:    return max(1, int(raw))
    except: return default

def _prompt_bool(label: str, default: bool = False) -> bool:
    d   = "Y/n" if default else "y/N"
    try:
        raw = input(color("  [»] ", C.YELLOW) +
                    color(f"{label} [{d}]: ", C.WHITE)).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print(); return default
    if not raw: return default
    return raw in ("y", "yes", "1", "true")

def _prompt_choice(label: str, choices: List[str], default: str = "") -> str:
    opts = "/".join(choices)
    raw  = _prompt(f"{label} [{opts}]", default)
    return raw if raw in choices else default
