from __future__ import annotations

from .constants import DEFAULT_TIMEOUT, MODE_CONFIGS

class OverlordConfig:
    def __init__(self):
        self.username:          str  = ""
        self.password:          str  = ""
        self.domain:            str  = "WORKGROUP"
        self.hashes:            str  = ""
        self.mode:              str  = "balanced"
        self.timeout:           int  = DEFAULT_TIMEOUT
        self.threads:           int  = 4
        self.output_dir:        str  = "overlord_results"
        self.log_file:          str  = "overlord.log"
        self.no_users:          bool = False
        self.no_groups:         bool = False
        self.no_shares:         bool = False
        self.no_policy:         bool = False
        self.no_nmap:           bool = True
        self.rid_cycling:       bool = False
        self.aggressive_write:  bool = False
        self.advanced:          bool = False
        self.rid_range:         str  = "500-550,1000-1100,1100-1200,2000-2100"
        self.debug:             bool = False
        self.verbose:           bool = False
        self.save_txt:          bool = True
        self.nmap_scripts:      str  = "smb-security-mode,smb2-security-mode,smb-vuln-ms17-010"

    def apply_mode(self):
        mc = MODE_CONFIGS.get(self.mode, MODE_CONFIGS["balanced"])
        if self.threads == 4:  # not user-overridden
            self.threads = mc["threads"]

_CFG = OverlordConfig()
