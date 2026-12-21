from __future__ import annotations

import logging.handlers
import shutil
import time
import traceback
from typing import List, Optional, Tuple

from .config import OverlordConfig
from .constants import DEFAULT_RID_RANGES, MAX_RETRIES, MODE_CONFIGS, OPTIONAL_TOOLS, REQUIRED_TOOLS, TOOL_NAME
from .credentials import CredentialManager
from .enum_modules import ConnectivityModule, DomainInfoModule, GroupEnumModule, NetBIOSModule, NmapModule, NullSessionModule, OSInfoModule, PasswordPolicyModule, SMBVersionModule, ShareEnumModule, UserEnumModule
from .executor import CommandExecutor
from .models import SMBTarget
from .risk_engine import RiskEngine
from .smb_module import SMBModule
from .ui import err, nfo
from .validate import _validate_ip

def _parse_rid_ranges(s: str) -> List[Tuple[int, int]]:
    out: List[Tuple[int, int]] = []
    for part in s.split(","):
        part = part.strip()
        if "-" in part:
            try:
                a, b = map(int, part.split("-", 1))
                out.append((min(a, b), max(a, b)))
            except ValueError:
                pass
    return out or DEFAULT_RID_RANGES

def _tool_ok(name: str) -> bool:
    return shutil.which(name) is not None

def _check_tools():
    missing = [t for t in REQUIRED_TOOLS if not _tool_ok(t)]
    optional_missing = [t for t in OPTIONAL_TOOLS if not _tool_ok(t)]
    if missing:
        err(f"Required tools missing: {', '.join(missing)}")
        nfo("Install with: sudo apt install samba-common-bin")
    if optional_missing:
        nfo(f"Optional tools not found: {', '.join(optional_missing)}")
    return not missing

# ═══════════════════════════════════════════════════════════════
#   SCAN ENGINE
# ═══════════════════════════════════════════════════════════════

def scan_target(ip: str, cfg: OverlordConfig,
                creds: CredentialManager,
                log: Optional[logging.Logger] = None) -> Optional[SMBTarget]:
    if log is None:
        log = logging.getLogger(TOOL_NAME)

    if not _validate_ip(ip):
        log.warning("Invalid IP: %s", ip)
        return None

    mc       = MODE_CONFIGS[cfg.mode]
    executor = CommandExecutor(
        timeout     = mc["timeout"],
        delay       = mc["delay"],
        jitter      = mc["jitter"],
        max_retries = MAX_RETRIES,
        debug       = cfg.debug,
    )

    info = SMBTarget(ip=ip)
    t0   = time.time()

    modules: List[SMBModule] = [
        ConnectivityModule(ip, executor, creds, log),
        NetBIOSModule(     ip, executor, creds, log),
        NullSessionModule( ip, executor, creds, log),
        OSInfoModule(      ip, executor, creds, log),
        DomainInfoModule(  ip, executor, creds, log),
    ]

    if not cfg.no_users:
        modules.append(UserEnumModule(
            ip, executor, creds, log,
            rid_ranges=_parse_rid_ranges(cfg.rid_range),
            rid_cycling=cfg.rid_cycling,
        ))
    if not cfg.no_groups:
        modules.append(GroupEnumModule(ip, executor, creds, log))
    if not cfg.no_policy:
        modules.append(PasswordPolicyModule(ip, executor, creds, log))
    if not cfg.no_shares:
        modules.append(ShareEnumModule(
            ip, executor, creds, log,
            aggressive_write=cfg.aggressive_write,
        ))
    modules.append(SMBVersionModule(ip, executor, creds, log))
    if not cfg.no_nmap:
        modules.append(NmapModule(
            ip, executor, creds, log, scripts=cfg.nmap_scripts))

    for mod in modules:
        try:
            info = mod.run(info)
        except Exception as exc:
            msg = f"{mod.__class__.__name__} error on {ip}: {exc}"
            info.errors.append(msg)
            log.warning(msg)
            if cfg.debug:
                traceback.print_exc()

    info.scan_time = round(time.time() - t0, 2)
    info = RiskEngine().analyze(info)
    log.info("Scan complete: %s  risk=%s  score=%d  time=%.2fs",
             ip, info.risk_level.value, info.risk_score, info.scan_time)
    return info
