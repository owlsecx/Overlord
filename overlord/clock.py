from __future__ import annotations

from datetime import datetime

def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def ts_compact() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")
