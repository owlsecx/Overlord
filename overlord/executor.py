from __future__ import annotations

import hashlib
import os
import random
import shutil
import subprocess
import threading
import time
from typing import Dict, List, Optional, Tuple

from .constants import BASE_DELAY, CACHE_TTL, DEFAULT_TIMEOUT, MAX_RETRIES
from .credentials import CredentialManager

class CommandExecutor:
    def __init__(self, timeout: int = DEFAULT_TIMEOUT,
                 delay: float = 0.5, jitter: float = 0.3,
                 max_retries: int = MAX_RETRIES,
                 debug: bool = False):
        self.timeout     = timeout
        self.delay       = delay
        self.jitter      = jitter
        self.max_retries = max_retries
        self.debug       = debug
        self._cache:    Dict[str, Tuple[float, Optional[str]]] = {}
        self._lock      = threading.Lock()
        self._last_exec = 0.0
        self._exec_count = 0
        self._fail_count = 0

    @property
    def stats(self) -> Dict[str, int]:
        return {"executed": self._exec_count, "failed": self._fail_count}

    def _cache_key(self, cmd: List[str], target: Optional[str]) -> str:
        raw = (target or "") + " ".join(cmd)
        return hashlib.sha256(raw.encode()).hexdigest()

    def _rate_limit(self):
        if self.delay > 0:
            elapsed = time.time() - self._last_exec
            needed  = self.delay - elapsed
            if self.jitter > 0:
                needed += random.uniform(-self.jitter * 0.5, self.jitter)
            if needed > 0:
                time.sleep(needed)
        self._last_exec = time.time()

    def execute(self, cmd: List[str], target: Optional[str] = None,
                use_cache: bool = True,
                env: Optional[Dict[str, str]] = None) -> Optional[str]:
        # Validate tool exists (first element)
        if cmd and not shutil.which(cmd[0]):
            return None

        key = self._cache_key(cmd, target)
        if use_cache:
            with self._lock:
                if key in self._cache:
                    ts, val = self._cache[key]
                    if time.time() - ts < CACHE_TTL:
                        return val

        merged_env = {**os.environ, **(env or {})}

        for attempt in range(self.max_retries):
            try:
                self._rate_limit()
                self._exec_count += 1
                res = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                    check=False,
                    env=merged_env,
                )
                output = (res.stdout or "").strip()
                stderr = (res.stderr or "").strip()

                # Combine stdout + stderr for tools that mix output
                combined = output or stderr or ""

                if res.returncode == 0 or combined:
                    if use_cache:
                        with self._lock:
                            self._cache[key] = (time.time(), combined)
                    return combined if combined else None

                if attempt < self.max_retries - 1:
                    backoff = BASE_DELAY * (2 ** attempt) + random.uniform(0, 0.5)
                    time.sleep(backoff)

            except subprocess.TimeoutExpired:
                self._fail_count += 1
                if attempt < self.max_retries - 1:
                    time.sleep(BASE_DELAY * (2 ** attempt))
            except FileNotFoundError:
                return None
            except Exception:
                break

        self._fail_count += 1
        return None

    def execute_creds(self, base: List[str], creds: CredentialManager,
                      extra: Optional[List[str]] = None,
                      target: Optional[str] = None,
                      use_cache: bool = True) -> Optional[str]:
        cmd = list(base)
        tool = base[0] if base else ""
        if "smbclient" in tool:
            cmd.extend(creds.smbclient_args())
        elif "rpcclient" in tool:
            cmd.extend(creds.rpcclient_args())
        if extra:
            cmd.extend(extra)
        return self.execute(cmd, target=target, use_cache=use_cache)
