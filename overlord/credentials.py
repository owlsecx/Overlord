from __future__ import annotations

import contextlib
import os
import tempfile
from typing import List, Optional

class CredentialManager:
    def __init__(self, username: str = "", password: str = "",
                 domain: str = "", hashes: str = ""):
        self.username         = username
        self.domain           = domain
        self.hashes           = hashes
        self.password_file:   Optional[str] = None
        self.credentials_file: Optional[str] = None
        self._password        = password

        if password:
            self._make_tmp(password, ".pass")
        elif hashes:
            self._make_tmp(hashes, ".hash")

    def _make_tmp(self, content: str, suffix: str):
        fd, self.password_file = tempfile.mkstemp(prefix="owl_smb_", suffix=suffix)
        try:
            with os.fdopen(fd, "w") as f:
                f.write(content)
            os.chmod(self.password_file, 0o600)
        except Exception:
            with contextlib.suppress(OSError):
                os.remove(self.password_file)
            raise

    def _make_creds_file(self):
        if not self.username:
            return
        fd, self.credentials_file = tempfile.mkstemp(
            prefix="owl_smb_", suffix=".creds")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(f"username = {self.username}\n")
                f.write(f"domain   = {self.domain or 'WORKGROUP'}\n")
                if self._password:
                    f.write(f"password = {self._password}\n")
            os.chmod(self.credentials_file, 0o600)
        except Exception:
            with contextlib.suppress(OSError):
                os.remove(self.credentials_file)
            raise

    def smbclient_args(self) -> List[str]:
        if not self.username:
            return ["-N"]
        if self.credentials_file:
            return ["-A", self.credentials_file]
        auth = f"{self.domain}\\{self.username}" if self.domain else self.username
        args = ["-U", auth]
        if self.hashes:
            args += ["--pw-nt-hash", self.hashes.split(":")[-1]]
        return args

    def rpcclient_args(self) -> List[str]:
        if not self.username:
            return ["-N"]
        if self.credentials_file:
            return ["-A", self.credentials_file]
        auth = f"{self.domain}\\{self.username}" if self.domain else self.username
        return ["-U", auth]

    def cleanup(self):
        for f in filter(None, [self.password_file, self.credentials_file]):
            with contextlib.suppress(OSError):
                if os.path.exists(f):
                    os.unlink(f)

    def __enter__(self):
        if self.username and not self.credentials_file:
            self._make_creds_file()
        return self

    def __exit__(self, *_):
        self.cleanup()

    def __repr__(self) -> str:
        auth = self.username or "null-session"
        dom  = f"@{self.domain}" if self.domain else ""
        return f"<Creds {auth}{dom}>"
