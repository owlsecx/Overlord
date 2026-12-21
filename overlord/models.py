from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional

from .enums import AccessType, RiskSeverity, SIDType, ShareType

@dataclass
class Vulnerability:
    name:         str
    severity:     RiskSeverity
    score:        int
    mitre_id:     Optional[str]  = None
    mitre_name:   Optional[str]  = None
    description:  str            = ""
    evidence:     Optional[str]  = None
    remediation:  Optional[str]  = None
    cve:          Optional[str]  = None

@dataclass
class SMBUser:
    rid:                 int
    name:                str
    sid_type:            SIDType   = SIDType.USER
    description:         str       = ""
    groups:              List[int] = field(default_factory=list)
    is_admin:            bool      = False
    is_domain_admin:     bool      = False
    is_enterprise_admin: bool      = False
    is_schema_admin:     bool      = False
    last_logon:          Optional[str] = None
    password_set:        Optional[str] = None
    flags:               List[str] = field(default_factory=list)
    bad_password_count:  int       = 0
    is_locked:           bool      = False
    is_disabled:         bool      = False
    is_password_never_expires: bool = False

@dataclass
class SMBGroup:
    rid:         int
    name:        str
    sid_type:    SIDType   = SIDType.GROUP
    description: str       = ""
    members:     List[int] = field(default_factory=list)
    is_builtin:  bool      = False

@dataclass
class SMBShare:
    name:                str
    type:                ShareType
    comment:             str        = ""
    access:              AccessType = AccessType.UNKNOWN
    path:                Optional[str] = None
    files:               List[str]  = field(default_factory=list)
    is_dfs:              bool       = False
    is_hidden:           bool       = False
    signing_required:    bool       = False
    encryption_required: bool       = False
    file_count:          int        = 0

@dataclass
class SMBSessionInfo:
    username:              str
    domain:                str
    os:                    str
    lanmanager:            str
    domain_sid:            Optional[str] = None
    is_null_session:       bool = False
    is_guest:              bool = False
    signing_required:      bool = False
    ntlm_used:             bool = False
    anonymous_pipe_access: bool = False

@dataclass
class PasswordPolicy:
    min_password_length:  int  = 0
    password_history:     int  = 0
    max_password_age:     Optional[int] = None
    min_password_age:     Optional[int] = None
    lockout_threshold:    Optional[int] = None
    lockout_duration:     Optional[int] = None
    lockout_window:       Optional[int] = None
    requires_complexity:  bool = False
    requires_anonymous:   bool = False
    store_cleartext:      bool = False

    def risk_level(self) -> int:
        """Returns a 0-30 risk score for the policy."""
        score = 0
        if self.min_password_length < 8:           score += 10
        if not self.requires_complexity:           score += 10
        if self.password_history < 5:              score += 5
        if not self.lockout_threshold:             score += 10
        if self.store_cleartext:                   score += 20
        return score

@dataclass
class NmapInfo:
    open_ports:   List[int]        = field(default_factory=list)
    service_info: Dict[int, str]   = field(default_factory=dict)
    scripts:      Dict[str, str]   = field(default_factory=dict)

@dataclass
class SMBTarget:
    ip:                    str
    hostname:              Optional[str] = None
    netbios_name:          Optional[str] = None
    netbios_domain:        Optional[str] = None
    dns_domain:            Optional[str] = None
    forest:                Optional[str] = None
    os:                    Optional[str] = None
    os_version:            Optional[str] = None
    domain_sid:            Optional[str] = None
    is_domain_controller:  bool = False
    users:                 Dict[int, SMBUser]    = field(default_factory=dict)
    groups:                Dict[int, SMBGroup]   = field(default_factory=dict)
    shares:                List[SMBShare]        = field(default_factory=list)
    sessions:              List[SMBSessionInfo]  = field(default_factory=list)
    password_policy:       Optional[PasswordPolicy] = None
    nmap_info:             Optional[NmapInfo]    = None
    signing_enabled:       bool = False
    smbv1_enabled:         bool = False
    smbv2_enabled:         bool = False
    smbv3_enabled:         bool = False
    smb_over_quic:         bool = False
    ntlm_used:             bool = False
    relay_possible:        bool = False
    vulnerabilities:       List[Vulnerability] = field(default_factory=list)
    risk_score:            int = 0
    risk_level:            RiskSeverity = RiskSeverity.LOW
    scan_time:             float = 0.0
    scan_timestamp:        str = field(default_factory=lambda: datetime.now().isoformat())
    errors:                List[str] = field(default_factory=list)
    warnings:              List[str] = field(default_factory=list)
