from __future__ import annotations

import concurrent.futures
import csv
import ipaddress
import json
import logging.handlers
import os
import threading
from typing import List, Optional

from .banner import banner
from .clock import ts_compact
from .colours import C, color
from .config import OverlordConfig, _CFG
from .constants import MAX_THREADS, MODE_CONFIGS
from .credentials import CredentialManager
from .enums import RiskSeverity
from .export import _diff_reports, save_results
from .logger import _setup_logger
from .models import SMBTarget
from .prompts import _prompt, _prompt_bool, _prompt_choice, _prompt_int
from .report import _RISK_COLOR, print_target_result
from .scanner import scan_target
from .screen import clear
from .spinner import Spinner
from .ui import err, nfo, ok, print_header, row, section, warn
from .validate import _validate_ip

def _make_creds(cfg: OverlordConfig) -> CredentialManager:
    return CredentialManager(
        username=cfg.username,
        password=cfg.password,
        domain=cfg.domain,
        hashes=cfg.hashes,
    )

def _get_log() -> logging.Logger:
    return _setup_logger(debug=_CFG.debug,
                         log_file=_CFG.log_file if _CFG.verbose else None)

def _ask_target(allow_multi: bool = False) -> str:
    if allow_multi:
        nfo("Enter a single IP, hostname, CIDR, or path to a file.")
    raw = _prompt("Target IP / hostname").strip()
    if not raw:
        err("No target specified.")
    return raw

def module_quick_scan():
    clear(); banner()
    print_header("Quick Scan — Connectivity + OS + SMB Versions")
    print()
    ip = _ask_target()
    if not ip:
        return

    cfg = _CFG
    cfg_bak = (cfg.no_users, cfg.no_groups, cfg.no_policy, cfg.no_shares)
    cfg.no_users = cfg.no_groups = cfg.no_policy = True
    cfg.no_shares = False

    try:
        nfo(f"Scanning {ip} — quick mode ({cfg.mode})")
        log = _get_log()
        with _make_creds(cfg) as creds:
            with Spinner(f"Scanning {ip}…"):
                info = scan_target(ip, cfg, creds, log)
    finally:
        cfg.no_users, cfg.no_groups, cfg.no_policy, cfg.no_shares = cfg_bak

    if info:
        print_target_result(info)
        if _prompt_bool("Save report?", True):
            saved = save_results(info, cfg.output_dir, cfg.save_txt)
            for p in saved: ok(f"Saved: {p}")
    else:
        err("Scan failed or target unreachable.")

def module_full_scan():
    clear(); banner()
    print_header("Full Scan — Users · Groups · Shares · Policy")
    print()
    ip = _ask_target()
    if not ip:
        return

    cfg = _CFG
    nfo(f"Mode: {cfg.mode}  |  Auth: {cfg.username or 'null session'}")
    log = _get_log()

    with _make_creds(cfg) as creds:
        with Spinner(f"Full scan {ip}…"):
            info = scan_target(ip, cfg, creds, log)

    if info:
        print_target_result(info)
        if _prompt_bool("Save report?", True):
            saved = save_results(info, cfg.output_dir, cfg.save_txt)
            for p in saved: ok(f"Saved: {p}")
    else:
        err("Scan failed.")

def module_multi_target():
    clear(); banner()
    print_header("Multi-Target Scan")
    print()
    nfo("Provide CIDR (e.g. 192.168.1.0/24) or a file with one IP per line.")
    raw = _prompt("CIDR / file path")
    if not raw:
        err("No input provided."); return

    targets: List[str] = []
    if os.path.isfile(raw):
        with open(raw, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    targets.append(line)
    else:
        try:
            net     = ipaddress.ip_network(raw, strict=False)
            targets = [str(h) for h in net.hosts()]
            if len(targets) > 254:
                warn(f"Large network: {len(targets)} hosts — this may take a while.")
        except ValueError:
            if _validate_ip(raw):
                targets = [raw]
            else:
                err(f"Invalid CIDR or file path: {raw}"); return

    if not targets:
        err("No valid targets found."); return

    cfg         = _CFG
    mc          = MODE_CONFIGS[cfg.mode]
    num_threads = min(cfg.threads, mc["threads"], MAX_THREADS, len(targets))
    nfo(f"{len(targets)} targets  |  mode={cfg.mode}  |  threads={num_threads}")
    print()

    results:     List[SMBTarget] = []
    lock         = threading.Lock()
    done_count   = 0
    log          = _get_log()

    def _scan_one(ip: str) -> Optional[SMBTarget]:
        nonlocal done_count
        with _make_creds(cfg) as creds:
            r = scan_target(ip, cfg, creds, log)
        with lock:
            done_count += 1
        return r

    with Spinner(f"Scanning {len(targets)} targets…") as spin:
        if num_threads > 1:
            with concurrent.futures.ThreadPoolExecutor(max_workers=num_threads) as pool:
                futs = {pool.submit(_scan_one, ip): ip for ip in targets}
                for fut in concurrent.futures.as_completed(futs):
                    spin.update(f"Scanning… {done_count}/{len(targets)}")
                    try:
                        r = fut.result(timeout=cfg.timeout * 4)
                        if r:
                            results.append(r)
                    except Exception:
                        pass
        else:
            for ip in targets:
                spin.update(f"Scanning {ip}…")
                r = _scan_one(ip)
                if r:
                    results.append(r)

    print_header(f"Multi-Target Summary — {len(results)}/{len(targets)} responsive hosts")
    section("Results")

    # Sort by risk score descending
    results.sort(key=lambda r: r.risk_score, reverse=True)

    for r in results:
        rc  = _RISK_COLOR.get(r.risk_level, C.WHITE)
        ns  = color("[NULL]", C.RED + C.BOLD) if any(
              s.is_null_session for s in r.sessions) else ""
        v1  = color("[SMBv1]", C.RED) if r.smbv1_enabled else ""
        gst = color("[GUEST]", C.ORANGE) if any(
              s.is_guest for s in r.sessions) else ""
        print("  " + color("│", C.YELLOW) + "  " +
              color(r.ip.ljust(18), C.WHITE) +
              color(f"score={r.risk_score:<4}", rc) +
              color(r.risk_level.value.ljust(10), rc) +
              color(f"users={len(r.users):<4}", C.DIM) +
              color(f"shares={len(r.shares):<4}", C.DIM) +
              ns + v1 + gst)

    if results and _prompt_bool("\nSave all reports?", True):
        os.makedirs(cfg.output_dir, exist_ok=True)
        ts    = ts_compact()
        csv_p = os.path.join(cfg.output_dir, f"overlord_summary_{ts}.csv")
        with open(csv_p, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["IP","Hostname","OS","Users","Groups","Shares",
                        "Null Session","Guest","SMBv1","Signing",
                        "Relay Possible","Risk Score","Risk Level",
                        "Findings","Scan Time"])
            for r in results:
                w.writerow([
                    r.ip,
                    r.hostname or "",
                    r.os or "",
                    len(r.users),
                    len(r.groups),
                    len(r.shares),
                    "Yes" if any(s.is_null_session for s in r.sessions) else "No",
                    "Yes" if any(s.is_guest        for s in r.sessions) else "No",
                    "Yes" if r.smbv1_enabled else "No",
                    "Yes" if r.signing_enabled else "No",
                    "Yes" if r.relay_possible else "No",
                    r.risk_score,
                    r.risk_level.value,
                    len(r.vulnerabilities),
                    f"{r.scan_time:.2f}",
                ])
        ok(f"CSV summary: {csv_p}")
        for r in results:
            saved = save_results(r, cfg.output_dir, cfg.save_txt)
            nfo(f"{r.ip} → {len(saved)} file(s) saved")

def module_compare_scans():
    clear(); banner()
    print_header("Compare Two Scan Reports")
    print()
    nfo("Select two JSON reports to compare.")

    out_dir = _CFG.output_dir
    if not os.path.isdir(out_dir):
        warn(f"Output directory not found: {out_dir}"); return

    jfiles = sorted([f for f in os.listdir(out_dir) if f.endswith(".json")],
                    reverse=True)
    if len(jfiles) < 2:
        warn("Need at least 2 JSON reports. Run more scans first."); return

    for i, f in enumerate(jfiles[:15], 1):
        print(f"  {color(str(i), C.CYAN)}  {f}")
    print()

    try:
        i1 = int(_prompt("First report number",  "1")) - 1
        i2 = int(_prompt("Second report number", "2")) - 1
        p1 = os.path.join(out_dir, jfiles[i1])
        p2 = os.path.join(out_dir, jfiles[i2])
    except (ValueError, IndexError):
        err("Invalid selection."); return

    try:
        with open(p1, encoding="utf-8") as f: d1 = json.load(f)
        with open(p2, encoding="utf-8") as f: d2 = json.load(f)
    except Exception as exc:
        err(f"Cannot read report: {exc}"); return

    _diff_reports(d1, d2)

def module_view_report():
    clear(); banner()
    print_header("View Saved Reports")
    print()
    out = _CFG.output_dir
    if not os.path.isdir(out):
        warn(f"Output directory not found: {out}")
        nfo("Run a scan first."); return

    jfiles = sorted([f for f in os.listdir(out) if f.endswith(".json")],
                    reverse=True)
    if not jfiles:
        warn("No JSON reports found."); return

    nfo(f"Found {len(jfiles)} report(s) in {out}")
    for i, f in enumerate(jfiles[:15], 1):
        sz = os.path.getsize(os.path.join(out, f)) // 1024
        print(f"  {color(str(i), C.CYAN)}  {f}  {color(f'({sz} KB)', C.DIM)}")
    print()

    idx = _prompt(f"Choose report [1–{min(15, len(jfiles))}]", "1")
    try:
        chosen = jfiles[int(idx) - 1]
    except (ValueError, IndexError):
        err("Invalid selection."); return

    path = os.path.join(out, chosen)
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except Exception as exc:
        err(f"Cannot read report: {exc}"); return

    tgt  = data.get("target", {})
    risk = data.get("risk",   {})
    smb  = data.get("smb",    {})
    sess = data.get("sessions", {})

    section("Target")
    row("IP",       tgt.get("ip","—"))
    row("Hostname", tgt.get("hostname","—"))
    row("Domain",   tgt.get("netbios_domain","—"))
    row("OS",       tgt.get("os","—"))
    row("DC",       "Yes" if tgt.get("is_domain_controller") else "No")

    section("Risk")
    try:   sev = RiskSeverity(risk.get("level","LOW"))
    except ValueError: sev = RiskSeverity.LOW
    rc = _RISK_COLOR.get(sev, C.WHITE)
    row("Score", color(f"{risk.get('score',0)}/100", rc))
    row("Level", color(risk.get("level","—"), rc))
    for v in risk.get("vulnerabilities", []):
        sev_s = v.get("severity","?")
        try:   sc = _RISK_COLOR.get(RiskSeverity(sev_s), C.WHITE)
        except ValueError: sc = C.WHITE
        mitre = color(f"  [{v.get('mitre_id','')}]", C.DIM) if v.get("mitre_id") else ""
        print("  " + color("│", C.YELLOW) + "  " +
              color(f"[{sev_s}]".ljust(12), sc) +
              color(v.get("name","?"), C.WHITE) + mitre)

    section("SMB")
    row("SMBv1",   color("ENABLED ⚠", C.RED) if smb.get("smbv1")
                   else color("Disabled", C.GREEN))
    row("Signing", color("Required", C.GREEN) if smb.get("signing")
                   else color("Not Required ⚠", C.ORANGE))
    row("Relay",   color("Possible ⚠", C.RED) if smb.get("relay_possible")
                   else color("No", C.GREEN))
    row("Null session", color("Yes ⚠", C.RED) if sess.get("null_session")
                        else color("No", C.GREEN))
    row("Guest",        color("Yes ⚠", C.ORANGE) if sess.get("guest_access")
                        else color("No", C.GREEN))

    row("Users",  len(data.get("users",  [])))
    row("Groups", len(data.get("groups", [])))
    row("Shares", len(data.get("shares", [])))
    row("Scan time", f"{data.get('scan_seconds', 0):.2f}s")

def module_settings():
    clear(); banner()
    print_header("Settings")
    print()
    cfg = _CFG

    section("Credentials")
    row("Username",    cfg.username  or color("null session", C.DIM))
    row("Password",    color("*" * len(cfg.password), C.DIM) if cfg.password
                       else color("none", C.DIM))
    row("Domain",      cfg.domain)
    row("Hashes",      cfg.hashes[:20] + "…" if cfg.hashes else color("none", C.DIM))

    section("Scan")
    row("Mode",             cfg.mode)
    row("Timeout",          f"{cfg.timeout}s")
    row("Threads",          cfg.threads)
    row("RID Range",        cfg.rid_range)
    row("RID Cycling",      cfg.rid_cycling)
    row("Aggressive Write", cfg.aggressive_write)
    row("Advanced",         cfg.advanced)
    row("Use Nmap",         not cfg.no_nmap)

    section("Filters")
    row("Skip Users",   cfg.no_users)
    row("Skip Groups",  cfg.no_groups)
    row("Skip Shares",  cfg.no_shares)
    row("Skip Policy",  cfg.no_policy)

    section("Output")
    row("Directory",   cfg.output_dir)
    row("Log File",    cfg.log_file)
    row("Save TXT",    cfg.save_txt)
    row("Debug",       cfg.debug)
    row("Verbose",     cfg.verbose)

    print()
    if not _prompt_bool("Edit settings?"):
        return

    section("Credentials")
    cfg.username = _prompt("Username (blank = null session)", cfg.username)
    if cfg.username:
        import getpass
        pw = getpass.getpass(color("  [»] Password: ", C.YELLOW))
        if pw:
            cfg.password = pw
        cfg.domain = _prompt("Domain", cfg.domain)
        cfg.hashes = _prompt("LM:NT hashes (optional)", cfg.hashes)
    else:
        cfg.password = ""
        cfg.hashes   = ""

    section("Scan Mode")
    cfg.mode    = _prompt_choice("Mode", ["stealth","balanced","aggressive"], cfg.mode)
    cfg.timeout = _prompt_int("Timeout (s)",  cfg.timeout)
    cfg.threads = _prompt_int("Threads",      cfg.threads)
    cfg.rid_range = _prompt("RID range (e.g. 500-550,1000-1050)", cfg.rid_range)

    section("Options")
    cfg.rid_cycling      = _prompt_bool("Force RID cycling?",      cfg.rid_cycling)
    cfg.aggressive_write = _prompt_bool("Aggressive write test?",  cfg.aggressive_write)
    cfg.advanced         = _prompt_bool("Advanced detection?",     cfg.advanced)
    cfg.no_nmap          = not _prompt_bool("Use nmap (if available)?", not cfg.no_nmap)
    cfg.no_users         = _prompt_bool("Skip user enumeration?",  cfg.no_users)
    cfg.no_groups        = _prompt_bool("Skip group enumeration?", cfg.no_groups)
    cfg.no_shares        = _prompt_bool("Skip share enumeration?", cfg.no_shares)
    cfg.no_policy        = _prompt_bool("Skip password policy?",   cfg.no_policy)

    section("Output")
    cfg.output_dir = _prompt("Output directory", cfg.output_dir)
    cfg.log_file   = _prompt("Log file",         cfg.log_file)
    cfg.save_txt   = _prompt_bool("Save plain-text report?", cfg.save_txt)
    cfg.debug      = _prompt_bool("Debug mode?",   cfg.debug)
    cfg.verbose    = _prompt_bool("Verbose logging?", cfg.verbose)

    cfg.apply_mode()
    print()
    ok("Settings saved.")
