from __future__ import annotations

from .colours import C, color
from .constants import MAX_DISPLAY_GROUPS, MAX_DISPLAY_SHARES, MAX_DISPLAY_USERS
from .enums import AccessType, RiskSeverity
from .models import SMBTarget
from .ui import err, nfo, print_header, row, section, warn

_RISK_COLOR = {
    RiskSeverity.LOW:      C.GREEN,
    RiskSeverity.MEDIUM:   C.YELLOW,
    RiskSeverity.HIGH:     C.ORANGE,
    RiskSeverity.CRITICAL: C.RED + C.BOLD,
}

def _risk_badge(sev: RiskSeverity) -> str:
    return color(f"[{sev.value}]", _RISK_COLOR.get(sev, C.WHITE))

def print_target_result(info: SMBTarget):
    print_header(f"Results — {info.ip}")

    section("Target Information")
    row("IP",               info.ip)
    row("Hostname",         info.hostname or "—")
    row("NetBIOS Name",     info.netbios_name or "—")
    row("Domain",           info.netbios_domain or "—")
    row("Domain SID",       (info.domain_sid[:40] + "…"
                             if info.domain_sid and len(info.domain_sid) > 40
                             else info.domain_sid or "—"))
    row("OS",               info.os or "—")
    row("OS Version",       info.os_version or "—")
    if info.is_domain_controller:
        warn("Domain Controller detected")

    section("Risk Assessment")
    rc = _RISK_COLOR.get(info.risk_level, C.WHITE)
    row("Score",     color(f"{info.risk_score}/100", rc))
    row("Level",     color(info.risk_level.value, rc))
    row("Findings",  len(info.vulnerabilities))
    for v in info.vulnerabilities:
        vc = _RISK_COLOR.get(v.severity, C.WHITE)
        mitre_str = color(f"  [{v.mitre_id}]", C.DIM) if v.mitre_id else ""
        cve_str   = color(f"  [{v.cve}]", C.MAGENTA) if v.cve else ""
        print("  " + color("│", C.YELLOW) + "  " +
              color(f"{v.severity.value:<10}", vc) +
              color(v.name, C.WHITE) + mitre_str + cve_str)
        if v.evidence:
            print("  " + color("│", C.YELLOW) + "     " +
                  color(f"Evidence: {v.evidence[:60]}", C.DIM))

    section("SMB Configuration")
    row("SMBv1",   color("ENABLED — CRITICAL", C.RED + C.BOLD)
                   if info.smbv1_enabled else color("Disabled", C.GREEN))
    row("SMBv2",   color("Enabled", C.GREEN) if info.smbv2_enabled else color("—", C.DIM))
    row("SMBv3",   color("Enabled", C.GREEN) if info.smbv3_enabled else color("—", C.DIM))
    row("Signing", color("Required", C.GREEN) if info.signing_enabled
                   else color("NOT required ⚠", C.ORANGE))
    row("Relay",   color("Possible ⚠", C.RED) if info.relay_possible
                   else color("No", C.GREEN))

    if any(s.is_null_session for s in info.sessions):
        section("Session Security")
        err("NULL SESSION ALLOWED — unauthenticated enumeration possible")
    if any(s.is_guest for s in info.sessions):
        section("Session Security") if not any(
            s.is_null_session for s in info.sessions) else None
        warn("Guest account access enabled")

    if info.users:
        section(f"Users  ({len(info.users)} found)")
        for rid, u in sorted(info.users.items())[:MAX_DISPLAY_USERS]:
            admin_tag  = color("  [ADMIN]",       C.RED)    if u.is_admin or u.is_domain_admin else ""
            da_tag     = color("  [DOMAIN ADMIN]", C.RED + C.BOLD) if u.is_domain_admin else ""
            status_tag = (color("  DISABLED", C.DIM)    if u.is_disabled else
                          color("  LOCKED",   C.ORANGE)  if u.is_locked   else
                          color("  PWD_NEVER_EXPIRES", C.YELLOW) if u.is_password_never_expires else "")
            print("  " + color("│", C.YELLOW) + "  " +
                  color(u.name.ljust(24), C.WHITE) +
                  color(f"RID:0x{rid:04x}", C.DIM) +
                  admin_tag + da_tag + status_tag)
        if len(info.users) > MAX_DISPLAY_USERS:
            nfo(f"… {len(info.users) - MAX_DISPLAY_USERS} more users — see full report")

    if info.groups:
        section(f"Groups  ({len(info.groups)} found)")
        for rid, g in sorted(info.groups.items())[:MAX_DISPLAY_GROUPS]:
            builtin = color(" [builtin]", C.DIM) if g.is_builtin else ""
            print("  " + color("│", C.YELLOW) + "  " +
                  color(g.name.ljust(28), C.CYAN) +
                  color(f"RID:0x{rid:04x}", C.DIM) +
                  color(f"  members={len(g.members)}", C.WHITE) + builtin)

    if info.shares:
        section(f"Shares  ({len(info.shares)} found)")
        for s in info.shares[:MAX_DISPLAY_SHARES]:
            ac = s.access
            ac_str = (color("READ+WRITE ⚠", C.RED)    if ac == AccessType.READ_WRITE else
                      color("WRITE ⚠",       C.ORANGE) if ac == AccessType.WRITE      else
                      color("READ",           C.GREEN)  if ac == AccessType.READ       else
                      color("NONE",           C.DIM)    if ac == AccessType.NONE       else
                      color("?",              C.DIM))
            dfs_tag    = color("[DFS]",    C.MAGENTA) if s.is_dfs    else ""
            hidden_tag = color("[HIDDEN]", C.DIM)     if s.is_hidden else ""
            print("  " + color("│", C.YELLOW) + "  " +
                  color(s.name.ljust(20), C.WHITE) +
                  color(f"[{s.type.value}]".ljust(10), C.DIM) +
                  ac_str + "  " + dfs_tag + hidden_tag +
                  color("  " + s.comment[:35], C.DIM))

    if info.password_policy:
        p = info.password_policy
        section("Password Policy")
        row("Min Length",      p.min_password_length,
            val_color=C.RED   if p.min_password_length < 8 else C.GREEN)
        row("Password History", p.password_history,
            val_color=C.ORANGE if p.password_history < 5 else C.GREEN)
        row("Complexity",       color("YES", C.GREEN) if p.requires_complexity
                                else color("NO  ⚠", C.RED))
        row("Lockout Threshold", p.lockout_threshold if p.lockout_threshold
                                 else color("None ⚠", C.RED))
        row("Lockout Duration",  f"{p.lockout_duration}s" if p.lockout_duration else "—")
        row("Store Cleartext",   color("YES — CRITICAL!", C.RED + C.BOLD) if p.store_cleartext
                                 else color("No", C.GREEN))

    if info.nmap_info and info.nmap_info.scripts:
        section("Nmap Script Results")
        for key, val in info.nmap_info.scripts.items():
            print("  " + color("│", C.YELLOW) + "  " +
                  color(key.ljust(32), C.CYAN) + color(val[:50], C.WHITE))

    if info.errors:
        section("Errors / Warnings")
        for e in info.errors:
            err(e)

    section("Scan Metrics")
    row("Duration",  f"{info.scan_time:.2f}s")
    row("Timestamp", info.scan_timestamp[:19])
    print()
