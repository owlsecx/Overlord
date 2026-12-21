from __future__ import annotations

from enum import Enum

class SIDType(Enum):
    USER        = 1
    GROUP       = 2
    DOMAIN      = 3
    ALIAS       = 4
    WELL_KNOWN  = 5
    DELETED     = 6
    INVALID     = 7
    UNKNOWN     = 8
    COMPUTER    = 9

class ShareType(Enum):
    DISK     = "disk"
    PRINTER  = "printer"
    IPC      = "ipc"
    SPECIAL  = "special"
    UNKNOWN  = "unknown"

class AccessType(Enum):
    NONE       = "none"
    READ       = "read"
    WRITE      = "write"
    READ_WRITE = "read_write"
    ADMIN      = "admin"
    UNKNOWN    = "unknown"

class RiskSeverity(Enum):
    LOW      = "LOW"
    MEDIUM   = "MEDIUM"
    HIGH     = "HIGH"
    CRITICAL = "CRITICAL"
