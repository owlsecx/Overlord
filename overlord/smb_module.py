from __future__ import annotations

import logging.handlers
from abc import ABC, abstractmethod
from typing import Optional

from .credentials import CredentialManager
from .executor import CommandExecutor
from .models import SMBTarget

class SMBModule(ABC):
    def __init__(self, target: str, executor: CommandExecutor,
                 creds: CredentialManager, log: logging.Logger):
        self.target   = target
        self.executor = executor
        self.creds    = creds
        self.log      = log

    @abstractmethod
    def run(self, info: SMBTarget) -> SMBTarget:
        pass

    def _rpc(self, command: str, use_cache: bool = True) -> Optional[str]:
        return self.executor.execute_creds(
            ["rpcclient", self.target, "--timeout", str(self.executor.timeout)],
            self.creds,
            extra=["-c", command],
            target=self.target,
            use_cache=use_cache,
        )

    def _smb_list(self, share: str = "") -> Optional[str]:
        if share:
            return self.executor.execute_creds(
                ["smbclient", f"//{self.target}/{share}"],
                self.creds,
                extra=["-c", "ls"],
                target=self.target,
                use_cache=False,
            )
        return self.executor.execute_creds(
            ["smbclient", "-L", f"//{self.target}"],
            self.creds,
            extra=["-m", "SMB3"],
            target=self.target,
            use_cache=False,
        )
