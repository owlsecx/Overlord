from __future__ import annotations

import threading
import time
from typing import Optional

from .colours import C, color

class Spinner:
    FRAMES = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]

    def __init__(self, msg: str):
        self._msg   = msg
        self._stop  = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def __enter__(self):
        self._thread = threading.Thread(target=self._spin, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=1)
        print("\r" + " " * (len(self._msg) + 14) + "\r", end="", flush=True)

    def update(self, msg: str):
        self._msg = msg

    def _spin(self):
        i = 0
        while not self._stop.is_set():
            print(f"\r  {color(self.FRAMES[i % len(self.FRAMES)], C.CYAN)}  "
                  f"{color(self._msg, C.DIM + C.WHITE)}",
                  end="", flush=True)
            i += 1
            time.sleep(0.08)
