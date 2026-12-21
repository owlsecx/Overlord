from __future__ import annotations

import argparse
import signal
import sys
import traceback

from .colours import C, color
from .config import _CFG
from .constants import WEBSITE
from .menu import main_menu
from .selftest import run_self_test


def main() -> None:
    _ap = argparse.ArgumentParser(prog="Overlord")
    _ap.add_argument("--self-test", action="store_true")
    _args, _ = _ap.parse_known_args()
    if _args.self_test:
        raise SystemExit(run_self_test())
    signal.signal(signal.SIGINT,
                  lambda s, f: (
                      print(color(f"\n\n  [!] Interrupted — {WEBSITE}  🦉\n",
                                  C.ORANGE)),
                      sys.exit(0)
                  ))
    try:
        main_menu()
    except KeyboardInterrupt:
        print(color(f"\n\n  [✔] Terminated — {WEBSITE}  🦉\n", C.YELLOW))
    except SystemExit:
        pass
    except EOFError:
        print(color(f"\n\n  [✔] Goodbye — {WEBSITE}  🦉\n", C.GREEN))
        sys.exit(0)
    except Exception as exc:
        print(color(f"\n  [✘] Fatal: {exc}", C.RED))
        if _CFG.debug:
            traceback.print_exc()
        sys.exit(1)
