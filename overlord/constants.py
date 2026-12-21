from __future__ import annotations

from typing import Any, Dict

OWL_LAB_DEFAULT = True
TOOL_NAME    = "Overlord"
VERSION      = "v1.0"
DEVELOPER    = "khaled.s.haddad"
WEBSITE      = "owlsec.org"

DEFAULT_RID_RANGES   = [(500, 550), (1000, 1100), (1100, 1200), (2000, 2100)]
MAX_THREADS          = 16
DEFAULT_TIMEOUT      = 15
CONNECT_TIMEOUT      = 5
MIN_TIMEOUT          = 3
MAX_TIMEOUT          = 60
CACHE_TTL            = 300
MAX_RETRIES          = 3
BASE_DELAY           = 1.0
MAX_DISPLAY_USERS    = 30
MAX_DISPLAY_GROUPS   = 20
MAX_DISPLAY_SHARES   = 50

MODE_CONFIGS: Dict[str, Dict[str, Any]] = {
    "stealth": {
        "threads": 2, "delay": 2.0, "jitter": 1.0,
        "write_test": False, "aggressive": False, "timeout": 20,
    },
    "balanced": {
        "threads": 4, "delay": 0.5, "jitter": 0.3,
        "write_test": True, "aggressive": False, "timeout": 15,
    },
    "aggressive": {
        "threads": 8, "delay": 0.1, "jitter": 0.05,
        "write_test": True, "aggressive": True, "timeout": 10,
    },
}

RISK_WEIGHTS: Dict[str, int] = {
    "null_session":           30,
    "guest_access":           25,
    "smb1_enabled":           25,
    "no_signing":             15,
    "weak_password_policy":   20,
    "anonymous_enumeration":  25,
    "writable_shares":        15,
    "high_privilege_users":   10,
    "no_lockout":             10,
    "cleartext_passwords":    20,
    "old_os":                 10,
}

MITRE_MAPPINGS: Dict[str, str] = {
    "null_session":           "T1046",
    "smb1_enabled":           "T1210",
    "no_signing":             "T1557.001",
    "writable_shares":        "T1021.002",
    "anonymous_enumeration":  "T1046",
    "guest_access":           "T1078.001",
    "no_lockout":             "T1110",
    "cleartext_passwords":    "T1003",
    "high_privilege_users":   "T1078.002",
}

MITRE_NAMES: Dict[str, str] = {
    "T1046":     "Network Service Discovery",
    "T1210":     "Exploitation of Remote Services",
    "T1557.001": "LLMNR/NBT-NS Poisoning",
    "T1021.002": "Remote Services: SMB/Windows Admin Shares",
    "T1078.001": "Valid Accounts: Default Accounts",
    "T1110":     "Brute Force",
    "T1003":     "OS Credential Dumping",
    "T1078.002": "Valid Accounts: Domain Accounts",
}

OLD_OS_PATTERNS = [
    "Windows XP", "Windows 2000", "Windows 2003",
    "Windows Vista", "Windows Server 2003", "Windows 7",
]

REQUIRED_TOOLS  = ["smbclient", "rpcclient"]
OPTIONAL_TOOLS  = ["nmblookup", "nbtscan", "nmap", "enum4linux"]
