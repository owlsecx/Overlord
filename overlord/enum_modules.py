from __future__ import annotations

import contextlib
import logging.handlers
import os
import re
import shutil
import socket
import tempfile
import uuid
from typing import Dict, List, Optional, Tuple

from .constants import CONNECT_TIMEOUT, DEFAULT_RID_RANGES
from .credentials import CredentialManager
from .enums import AccessType, SIDType, ShareType
from .executor import CommandExecutor
from .models import NmapInfo, PasswordPolicy, SMBGroup, SMBSessionInfo, SMBShare, SMBTarget, SMBUser
from .smb_module import SMBModule
from .ui import dbg, nfo, warn

class ConnectivityModule(SMBModule):
    PORTS = [445, 139]

    def run(self, info: SMBTarget) -> SMBTarget:
        reachable = False
        for port in self.PORTS:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(CONNECT_TIMEOUT)
            try:
                if s.connect_ex((self.target, port)) == 0:
                    nfo(f"Port {port}/tcp open")
                    reachable = True
                    break
            except OSError:
                pass
            finally:
                s.close()

        if not reachable:
            info.errors.append(f"Host {self.target} unreachable on ports 445/139")
            warn(f"Host {self.target} does not appear to have SMB open")
        return info


class NetBIOSModule(SMBModule):
    def run(self, info: SMBTarget) -> SMBTarget:
        # Try nbtscan first
        if shutil.which("nbtscan"):
            out = self.executor.execute(
                ["nbtscan", "-s", ",", self.target],
                target=self.target, use_cache=False)
            if out:
                for line in out.splitlines():
                    if self.target in line:
                        parts = line.split(",")
                        if len(parts) >= 3:
                            info.netbios_name   = parts[1].strip()
                            info.netbios_domain = parts[2].strip()
                        break

        # Fallback to nmblookup
        if not info.netbios_name and shutil.which("nmblookup"):
            out = self.executor.execute(
                ["nmblookup", "-A", self.target],
                target=self.target, use_cache=False)
            if out:
                for line in out.splitlines():
                    line = line.strip()
                    if "<00>" in line and "UNIQUE" in line:
                        info.netbios_name = line.split()[0].strip()
                    elif "<1e>" in line or "<1c>" in line:
                        info.netbios_domain = line.split()[0].strip()

        # Try DNS hostname
        if not info.hostname:
            try:
                info.hostname = socket.gethostbyaddr(self.target)[0]
            except (socket.herror, socket.gaierror):
                pass

        return info


class NullSessionModule(SMBModule):
    def run(self, info: SMBTarget) -> SMBTarget:
        # Null session test
        out = self.executor.execute(
            ["smbclient", "-L", f"//{self.target}", "-N", "-m", "SMB3"],
            target=self.target, use_cache=False)
        if out and "NT_STATUS_ACCESS_DENIED" not in out:
            sess = SMBSessionInfo("", "", "", "", is_null_session=True)
            if "Anonymous" in out or "IPC$" in out:
                sess.anonymous_pipe_access = True
                warn("Anonymous named-pipe enumeration possible")
            info.sessions.append(sess)
            warn("NULL SESSION allowed — unauthenticated enumeration possible")

        # Guest session test
        guest_creds = CredentialManager(username="guest", password="")
        with guest_creds:
            gout = self.executor.execute_creds(
                ["smbclient", "-L", f"//{self.target}"],
                guest_creds,
                extra=["-m", "SMB3"],
                target=self.target, use_cache=False)
            if gout and "NT_STATUS_LOGON_FAILURE" not in (gout or ""):
                info.sessions.append(SMBSessionInfo(
                    "guest", "", "", "", is_guest=True))
                warn("Guest account access enabled")

        return info


class OSInfoModule(SMBModule):
    def run(self, info: SMBTarget) -> SMBTarget:
        out = self.executor.execute_creds(
            ["smbclient", "-L", f"//{self.target}", "-m", "SMB3"],
            self.creds, target=self.target, use_cache=True)
        if out:
            for line in out.splitlines():
                if "Domain" in line and "=" in line:
                    val = line.split("=", 1)[1].strip()
                    if val: info.netbios_domain = val
                elif "OS" in line and "=" in line:
                    val = line.split("=", 1)[1].strip()
                    if val:
                        info.os = val
                        if "Domain Controller" in val or "DC" in val:
                            info.is_domain_controller = True
                elif "Server" in line and "=" in line:
                    val = line.split("=", 1)[1].strip()
                    if val and not info.hostname:
                        info.hostname = val
        return info


class DomainInfoModule(SMBModule):
    def run(self, info: SMBTarget) -> SMBTarget:
        out = self._rpc("lsaquery")
        if out:
            m = re.search(r"Domain Name:\s*(\S+)", out, re.I)
            if m and m.group(1) not in ("(null)", ""):
                info.netbios_domain = m.group(1)
            m = re.search(r"Domain SID:\s*(\S+)", out, re.I)
            if m:
                info.domain_sid = m.group(1)
                if info.domain_sid == "S-1-5-0":
                    info.domain_sid = None

        # Try SAMR server info
        out2 = self._rpc("srvinfo")
        if out2:
            m = re.search(r"SERVER_TYPE.*PDC", out2, re.I)
            if m:
                info.is_domain_controller = True
        return info


class UserEnumModule(SMBModule):
    def __init__(self, target: str, executor: CommandExecutor,
                 creds: CredentialManager, log: logging.Logger,
                 rid_ranges: Optional[List[Tuple[int, int]]] = None,
                 rid_cycling: bool = False):
        super().__init__(target, executor, creds, log)
        self.rid_ranges  = rid_ranges or DEFAULT_RID_RANGES
        self.rid_cycling = rid_cycling

    def run(self, info: SMBTarget) -> SMBTarget:
        users = self._enum_dom_users()

        # Also try enumdomains + enumdomusers via rpcclient enumdomains
        if not users:
            users = self._enum_via_samr()

        # RID cycling fallback
        if (not users or self.rid_cycling) and info.domain_sid:
            cycled = self._rid_cycle(info.domain_sid)
            for rid, u in cycled.items():
                if rid not in users:
                    users[rid] = u

        if users:
            info.users = users
            # Enrich high-interest RIDs
            for rid in list(users.keys()):
                if rid in (500, 501, 512, 513, 519, 544, 545, 548):
                    users[rid] = self._user_details(users[rid])
            nfo(f"Found {len(users)} user(s)")

        return info

    def _enum_dom_users(self) -> Dict[int, SMBUser]:
        users: Dict[int, SMBUser] = {}
        out = self._rpc("enumdomusers")
        if not out:
            return users
        for m in re.finditer(r'user:\[(.*?)\]\s*rid:\[(0x[0-9a-fA-F]+)\]', out):
            try:
                rid = int(m.group(2), 16)
                users[rid] = SMBUser(rid=rid, name=m.group(1))
            except ValueError:
                pass
        return users

    def _enum_via_samr(self) -> Dict[int, SMBUser]:
        users: Dict[int, SMBUser] = {}
        out = self._rpc("enumdomusers 0")
        if not out:
            return users
        for m in re.finditer(r'user:\[(.*?)\]\s*rid:\[(0x[0-9a-fA-F]+)\]', out):
            try:
                rid = int(m.group(2), 16)
                users[rid] = SMBUser(rid=rid, name=m.group(1))
            except ValueError:
                pass
        return users

    def _rid_cycle(self, domain_sid: str) -> Dict[int, SMBUser]:
        users: Dict[int, SMBUser] = {}
        sid_base = domain_sid.rstrip("-") + "-"
        for start, end in self.rid_ranges:
            for rid in range(start, end + 1):
                out = self._rpc(f"lookupsids {sid_base}{rid}", use_cache=False)
                if out:
                    # type 1 = user, type 2 = group
                    m = re.search(r"(\S+)\s+\((\d)\)", out)
                    if m and m.group(2) == "1":
                        name = m.group(1).split("\\")[-1]
                        users[rid] = SMBUser(rid=rid, name=name, sid_type=SIDType.USER)
        return users

    def _user_details(self, u: SMBUser) -> SMBUser:
        out = self._rpc(f"queryuser 0x{u.rid:x}")
        if not out:
            out = self._rpc(f"queryuser {u.name}")
        if out:
            for line in out.splitlines():
                l = line.strip()
                if re.search(r"ACCOUNT_DISABLED",      l, re.I): u.is_disabled = True
                if re.search(r"ACCOUNT_LOCKOUT",       l, re.I): u.is_locked   = True
                if re.search(r"PASSWORD_NEVER_EXPIRE",  l, re.I): u.is_password_never_expires = True
                if re.search(r"acct_desc.*admin",      l, re.I): u.is_admin    = True
                m = re.search(r"Group rid:\s*\[(0x[0-9a-fA-F]+)\]", l, re.I)
                if m:
                    with contextlib.suppress(ValueError):
                        u.groups.append(int(m.group(1), 16))
            # RID 500 is always built-in Administrator
            if u.rid == 500:
                u.is_admin = True
            # Check group membership for domain admins (RID 512)
            if 512 in u.groups:
                u.is_domain_admin = True
                u.is_admin        = True
        return u


class GroupEnumModule(SMBModule):
    def run(self, info: SMBTarget) -> SMBTarget:
        groups: Dict[int, SMBGroup] = {}

        # Domain groups
        out = self._rpc("enumdomgroups")
        if out:
            for m in re.finditer(r'group:\[(.*?)\]\s*rid:\[(0x[0-9a-fA-F]+)\]', out):
                try:
                    rid  = int(m.group(2), 16)
                    name = m.group(1)
                    g    = SMBGroup(rid=rid, name=name,
                                   is_builtin="builtin" in name.lower() or rid < 1000)
                    mout = self._rpc(f"querygroupmem 0x{rid:x}")
                    if mout:
                        for mm in re.finditer(r'rid:\[(0x[0-9a-fA-F]+)\]', mout):
                            with contextlib.suppress(ValueError):
                                g.members.append(int(mm.group(1), 16))
                    groups[rid] = g
                except ValueError:
                    pass

        # Builtin aliases
        bout = self._rpc("enumalsgroups builtin")
        if bout:
            for m in re.finditer(r'group:\[(.*?)\]\s*rid:\[(0x[0-9a-fA-F]+)\]', bout):
                try:
                    rid  = int(m.group(2), 16)
                    name = m.group(1)
                    if rid not in groups:
                        g = SMBGroup(rid=rid, name=name, is_builtin=True)
                        aout = self._rpc(f"queryaliasmem builtin 0x{rid:x}")
                        if aout:
                            for mm in re.finditer(r'S-1-5-\S+', aout):
                                pass  # SIDs logged but not resolved here
                        groups[rid] = g
                except ValueError:
                    pass

        if groups:
            info.groups = groups
            nfo(f"Found {len(groups)} group(s)")
        return info


class PasswordPolicyModule(SMBModule):
    def run(self, info: SMBTarget) -> SMBTarget:
        out = self._rpc("getdompwinfo")
        if not out:
            out = self._rpc("getusrdompwinfo 0x1f4")  # RID 500

        if out:
            p = PasswordPolicy()
            int_fields  = ["min_password_length", "password_history",
                           "max_password_age", "min_password_age",
                           "lockout_threshold", "lockout_duration", "lockout_window"]
            bool_fields = ["requires_complexity", "requires_anonymous", "store_cleartext"]
            for fname in int_fields:
                m = re.search(rf"{fname}[:\s=]*(\d+)", out, re.I)
                if m:
                    with contextlib.suppress(ValueError):
                        setattr(p, fname, int(m.group(1)))
            for fname in bool_fields:
                m = re.search(rf"{fname}[:\s=]*(\w+)", out, re.I)
                if m:
                    setattr(p, fname, m.group(1).lower() in ("true","1","yes"))
            info.password_policy = p
            nfo(f"Password policy: minlen={p.min_password_length}, "
                f"complexity={'yes' if p.requires_complexity else 'no'}, "
                f"lockout={p.lockout_threshold or 'none'}")

        return info


class ShareEnumModule(SMBModule):
    def __init__(self, target: str, executor: CommandExecutor,
                 creds: CredentialManager, log: logging.Logger,
                 aggressive_write: bool = False,
                 list_files: bool = False):
        super().__init__(target, executor, creds, log)
        self.aggressive_write = aggressive_write
        self.list_files       = list_files

    def run(self, info: SMBTarget) -> SMBTarget:
        out = self.executor.execute_creds(
            ["smbclient", "-L", f"//{self.target}", "-m", "SMB3"],
            self.creds, target=self.target, use_cache=False)
        if not out:
            return info

        shares: List[SMBShare] = []
        in_section = False
        for line in out.splitlines():
            stripped = line.strip()
            if re.search(r"Sharename\s+Type\s+Comment", stripped, re.I):
                in_section = True; continue
            if in_section:
                if not stripped or stripped.startswith("-") or stripped.startswith("="):
                    in_section = False; continue
                m = re.match(r"^(\S+)\s+(\S+)(?:\s+(.*))?$", stripped)
                if m:
                    name, type_str, comment = m.group(1), m.group(2), m.group(3) or ""
                    type_l = type_str.lower()
                    stype  = (ShareType.DISK    if "disk"    in type_l else
                              ShareType.IPC     if "ipc"     in type_l else
                              ShareType.PRINTER if "print"   in type_l else
                              ShareType.UNKNOWN)
                    sh = SMBShare(
                        name=name, type=stype, comment=comment,
                        is_dfs="dfs" in comment.lower(),
                        is_hidden=name.endswith("$"),
                    )
                    if sh.type not in (ShareType.IPC,):
                        sh.access = self._check_access(sh)
                    shares.append(sh)

        if shares:
            info.shares = shares
            writable = sum(1 for s in shares if s.access in
                           (AccessType.WRITE, AccessType.READ_WRITE))
            nfo(f"Found {len(shares)} share(s), {writable} writable")

        return info

    def _check_access(self, share: SMBShare) -> AccessType:
        out = self.executor.execute_creds(
            ["smbclient", f"//{self.target}/{share.name}"],
            self.creds, extra=["-c", "ls"],
            target=self.target, use_cache=False)
        if out is None or "NT_STATUS_ACCESS_DENIED" in (out or "") \
                or "NT_STATUS_LOGON_FAILURE" in (out or ""):
            return AccessType.NONE
        if not out:
            return AccessType.NONE

        if self.aggressive_write:
            test_name = f".owl_test_{uuid.uuid4().hex[:8]}.tmp"
            fd, tmp_path = tempfile.mkstemp()
            try:
                os.write(fd, b"overlord write test")
                os.close(fd)
                wout = self.executor.execute_creds(
                    ["smbclient", f"//{self.target}/{share.name}"],
                    self.creds, extra=["-c", f"put {tmp_path} {test_name}"],
                    target=self.target, use_cache=False)
                if wout is not None and "NT_STATUS" not in (wout or ""):
                    # Clean up test file
                    self.executor.execute_creds(
                        ["smbclient", f"//{self.target}/{share.name}"],
                        self.creds, extra=["-c", f"rm {test_name}"],
                        target=self.target, use_cache=False)
                    return AccessType.READ_WRITE
            finally:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_path)

        return AccessType.READ


class SMBVersionModule(SMBModule):
    _PROTO_MAP = {
        "smbv1_enabled": ("NT1",  "SMB1"),
        "smbv2_enabled": ("SMB2", "SMB2"),
        "smbv3_enabled": ("SMB3", "SMB3"),
    }

    def run(self, info: SMBTarget) -> SMBTarget:
        for attr, (proto, _) in self._PROTO_MAP.items():
            out = self.executor.execute(
                ["smbclient", "-L", f"//{self.target}", "-N", "-m", proto],
                target=self.target, use_cache=False)
            # Treat non-"NT_STATUS_CONNECTION_RESET" responses as supported
            setattr(info, attr,
                    out is not None and "NT_STATUS_CONNECTION_RESET" not in (out or ""))

        # Signing test
        sign_out = self.executor.execute(
            ["smbclient", "-L", f"//{self.target}", "-N",
             "-m", "SMB3", "--signing=required"],
            target=self.target, use_cache=False)
        info.signing_enabled = sign_out is not None and \
                               "NT_STATUS_ACCESS_DENIED" not in (sign_out or "")
        info.relay_possible  = not info.signing_enabled and info.smbv3_enabled

        dbg(f"SMBv1={info.smbv1_enabled} v2={info.smbv2_enabled} "
            f"v3={info.smbv3_enabled} signing={info.signing_enabled}")
        return info


class NmapModule(SMBModule):
    """Optional nmap integration for deeper SMB analysis."""

    def __init__(self, target: str, executor: CommandExecutor,
                 creds: CredentialManager, log: logging.Logger,
                 scripts: str = "smb-security-mode,smb2-security-mode"):
        super().__init__(target, executor, creds, log)
        self.scripts = scripts

    def run(self, info: SMBTarget) -> SMBTarget:
        if not shutil.which("nmap"):
            return info
        cmd = [
            "nmap", "-p", "445,139",
            "--script", self.scripts,
            "-sV", "--open", "-T4",
            self.target,
        ]
        out = self.executor.execute(cmd, target=self.target, use_cache=False)
        if not out:
            return info

        nmap_info = NmapInfo()
        for line in out.splitlines():
            # Detect open ports
            pm = re.match(r"(\d+)/tcp\s+open", line)
            if pm:
                with contextlib.suppress(ValueError):
                    nmap_info.open_ports.append(int(pm.group(1)))
            # Script output lines: |  script-name: value
            sm = re.match(r"\|\s+([\w\-]+):\s+(.*)", line)
            if sm:
                nmap_info.scripts[sm.group(1).strip()] = sm.group(2).strip()

        # Override SMBv1 detection if nmap confirms it
        if "smb-security-mode" in nmap_info.scripts:
            sec = nmap_info.scripts["smb-security-mode"]
            if "message_signing: disabled" in sec.lower():
                info.signing_enabled = False
            if "smb: Server does not support" not in sec:
                pass  # leave existing detection

        info.nmap_info = nmap_info
        return info
