from __future__ import annotations

import logging.handlers
from typing import Optional

from .constants import TOOL_NAME

def _setup_logger(debug: bool = False, log_file: Optional[str] = None) -> logging.Logger:
    log = logging.getLogger(TOOL_NAME)
    log.setLevel(logging.DEBUG if debug else logging.INFO)
    log.handlers.clear()
    fmt = logging.Formatter("%(asctime)s  %(levelname)-8s  %(message)s",
                             datefmt="%Y-%m-%d %H:%M:%S")
    if log_file:
        try:
            fh = logging.handlers.RotatingFileHandler(
                log_file, maxBytes=5 * 1024 * 1024, backupCount=3,
                encoding="utf-8")
            fh.setFormatter(fmt)
            log.addHandler(fh)
        except OSError:
            pass
    log.addHandler(logging.NullHandler())
    return log
