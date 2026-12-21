from __future__ import annotations

from typing import List, Optional

from .constants import MITRE_MAPPINGS, MITRE_NAMES, OLD_OS_PATTERNS, RISK_WEIGHTS
from .enums import AccessType, RiskSeverity
from .models import SMBTarget, Vulnerability

class RiskEngine:
    def analyze(self, target: SMBTarget) -> SMBTarget:
        vulns:  List[Vulnerability] = []
        total   = 0

        def add(name: str, severity: RiskSeverity, score: int,
                key: str = "", desc: str = "",
                evidence: Optional[str] = None,
                remediation: Optional[str] = None,
                cve: Optional[str] = None):
            nonlocal total
            mitre_id   = MITRE_MAPPINGS.get(key, None)
            mitre_name = MITRE_NAMES.get(mitre_id or "", None)
            vulns.append(Vulnerability(
                name=name, severity=severity, score=score,
                mitre_id=mitre_id, mitre_name=mitre_name,
                description=desc, evidence=evidence,
                remediation=remediation, cve=cve,
            ))
            total += score

        # ── Null session ──────────────────────────────────────
        if any(s.is_null_session for s in target.sessions):
            add("Null Session Allowed", RiskSeverity.CRITICAL,
                RISK_WEIGHTS["null_session"], "null_session",
                "Anonymous null sessions allowed — unauthenticated enumeration possible.",
                remediation="Disable null sessions via registry: "
                            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\RestrictAnonymous=2")

        # ── Guest access ──────────────────────────────────────
        if any(s.is_guest for s in target.sessions):
            add("Guest Access Enabled", RiskSeverity.HIGH,
                RISK_WEIGHTS["guest_access"], "guest_access",
                "Guest account has network access.",
                remediation="Disable guest account via Group Policy > "
                            "Computer Configuration > Windows Settings > "
                            "Security Settings > Local Policies.")

        # ── SMBv1 ─────────────────────────────────────────────
        if target.smbv1_enabled:
            add("SMBv1 Enabled", RiskSeverity.CRITICAL,
                RISK_WEIGHTS["smb1_enabled"], "smb1_enabled",
                "Legacy SMBv1 is enabled — vulnerable to EternalBlue and WannaCry.",
                remediation="Disable SMBv1: Set-SmbServerConfiguration -EnableSMB1Protocol $false",
                cve="CVE-2017-0144")

        # ── SMB Signing ───────────────────────────────────────
        if not target.signing_enabled:
            add("SMB Signing Not Required", RiskSeverity.MEDIUM,
                RISK_WEIGHTS["no_signing"], "no_signing",
                "SMB signing not required — NTLM relay attacks possible.",
                remediation="Enable SMB signing via GPO: "
                            "Microsoft network server: Digitally sign communications (always)")

        # ── Password policy ───────────────────────────────────
        if target.password_policy:
            p       = target.password_policy
            pw_risk = p.risk_level()
            if pw_risk >= 10:
                sev = RiskSeverity.HIGH if pw_risk >= 25 else RiskSeverity.MEDIUM
                details = []
                if p.min_password_length < 8:    details.append(f"min length={p.min_password_length}")
                if not p.requires_complexity:     details.append("no complexity")
                if p.password_history < 5:        details.append(f"history={p.password_history}")
                if not p.lockout_threshold:       details.append("no lockout")
                if p.store_cleartext:             details.append("stores cleartext!")
                add("Weak Password Policy", sev, min(pw_risk, 25),
                    "weak_password_policy",
                    "Password policy does not meet security best practices.",
                    evidence=", ".join(details),
                    remediation="Strengthen password policy via Group Policy.")
            if not p.lockout_threshold:
                add("No Account Lockout", RiskSeverity.HIGH,
                    RISK_WEIGHTS["no_lockout"], "no_lockout",
                    "No account lockout configured — brute-force attacks possible.",
                    remediation="Configure account lockout: threshold≤5, duration≥30min")
            if p.store_cleartext:
                add("Reversible Encryption Enabled", RiskSeverity.CRITICAL,
                    RISK_WEIGHTS["cleartext_passwords"], "cleartext_passwords",
                    "Passwords stored with reversible encryption (recoverable).",
                    remediation="Disable 'Store passwords using reversible encryption' in GPO.")

        # ── Writable shares ───────────────────────────────────
        writable = [s for s in target.shares
                    if s.access in (AccessType.WRITE, AccessType.READ_WRITE)]
        if writable:
            add("Writable Shares Found", RiskSeverity.MEDIUM,
                min(len(writable) * 5, RISK_WEIGHTS["writable_shares"]),
                "writable_shares",
                f"Found {len(writable)} writable share(s) — data exfiltration risk.",
                evidence=", ".join(s.name for s in writable[:8]),
                remediation="Restrict write permissions on shares to authorised users only.")

        # ── High privilege users ──────────────────────────────
        admins = [u for u in target.users.values()
                  if u.is_admin or u.is_domain_admin or u.is_enterprise_admin]
        if admins:
            add("High Privilege Accounts", RiskSeverity.MEDIUM,
                min(len(admins) * 2, RISK_WEIGHTS["high_privilege_users"]),
                "high_privilege_users",
                f"Found {len(admins)} high-privilege account(s).",
                evidence=", ".join(u.name for u in admins[:8]),
                remediation="Apply principle of least privilege; audit admin accounts.")

        # ── Anonymous enumeration via pipes ──────────────────
        if any(s.anonymous_pipe_access for s in target.sessions):
            add("Anonymous Pipe Enumeration", RiskSeverity.HIGH,
                RISK_WEIGHTS["anonymous_enumeration"], "anonymous_enumeration",
                "Anonymous users can enumerate via named pipes.",
                remediation="Set RestrictAnonymous=1 and RestrictAnonymousSAM=1 in registry.")

        # ── Relay possible ────────────────────────────────────
        if target.relay_possible:
            add("NTLM Relay Attack Possible", RiskSeverity.HIGH,
                10, "no_signing",
                "SMB signing not required and SMBv3 active — relay attacks likely.",
                remediation="Enable SMB signing and consider SMB encryption.")

        # ── Old / EOL operating system ────────────────────────
        if target.os:
            for pattern in OLD_OS_PATTERNS:
                if pattern.lower() in target.os.lower():
                    add("End-of-Life Operating System", RiskSeverity.HIGH,
                        RISK_WEIGHTS["old_os"], "",
                        f"Detected OS may be EOL: {target.os}",
                        remediation="Upgrade to a supported OS version immediately.")
                    break

        total = min(total, 100)
        if total >= 70:   risk = RiskSeverity.CRITICAL
        elif total >= 50: risk = RiskSeverity.HIGH
        elif total >= 30: risk = RiskSeverity.MEDIUM
        else:             risk = RiskSeverity.LOW

        target.vulnerabilities = sorted(vulns, key=lambda v: v.score, reverse=True)
        target.risk_score      = total
        target.risk_level      = risk
        return target
