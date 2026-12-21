from __future__ import annotations

import json
import os
from typing import Any, Dict, List

from .clock import ts_compact
from .colours import C, color
from .constants import DEVELOPER, TOOL_NAME, VERSION, WEBSITE
from .models import SMBTarget
from .ui import err, ok, print_header, section

def _to_json_dict(info: SMBTarget) -> Dict[str, Any]:
    return {
        "tool":      TOOL_NAME,
        "version":   VERSION,
        "developer": DEVELOPER,
        "website":   WEBSITE,
        "timestamp": info.scan_timestamp,
        "scan_seconds": info.scan_time,
        "target": {
            "ip":                    info.ip,
            "hostname":              info.hostname,
            "netbios_name":          info.netbios_name,
            "netbios_domain":        info.netbios_domain,
            "dns_domain":            info.dns_domain,
            "os":                    info.os,
            "os_version":            info.os_version,
            "domain_sid":            info.domain_sid,
            "is_domain_controller":  info.is_domain_controller,
        },
        "smb": {
            "smbv1":           info.smbv1_enabled,
            "smbv2":           info.smbv2_enabled,
            "smbv3":           info.smbv3_enabled,
            "signing":         info.signing_enabled,
            "relay_possible":  info.relay_possible,
            "smb_over_quic":   info.smb_over_quic,
            "ntlm":            info.ntlm_used,
        },
        "sessions": {
            "null_session": any(s.is_null_session for s in info.sessions),
            "guest_access": any(s.is_guest        for s in info.sessions),
            "anon_pipes":   any(s.anonymous_pipe_access for s in info.sessions),
        },
        "users": [
            {
                "rid":            f"0x{rid:04x}",
                "rid_decimal":    rid,
                "name":           u.name,
                "is_admin":       u.is_admin,
                "is_domain_admin": u.is_domain_admin,
                "is_disabled":    u.is_disabled,
                "is_locked":      u.is_locked,
                "pwd_never_expires": u.is_password_never_expires,
                "flags":          u.flags,
                "groups":         [f"0x{g:x}" for g in u.groups],
            }
            for rid, u in sorted(info.users.items())
        ],
        "groups": [
            {
                "rid":          f"0x{rid:04x}",
                "rid_decimal":  rid,
                "name":         g.name,
                "member_count": len(g.members),
                "is_builtin":   g.is_builtin,
                "members":      [f"0x{m:x}" for m in g.members],
            }
            for rid, g in sorted(info.groups.items())
        ],
        "shares": [
            {
                "name":       s.name,
                "type":       s.type.value,
                "access":     s.access.value,
                "comment":    s.comment,
                "is_dfs":     s.is_dfs,
                "is_hidden":  s.is_hidden,
            }
            for s in info.shares
        ],
        "password_policy": {
            "min_length":        info.password_policy.min_password_length,
            "history":           info.password_policy.password_history,
            "complexity":        info.password_policy.requires_complexity,
            "lockout_threshold": info.password_policy.lockout_threshold,
            "lockout_duration":  info.password_policy.lockout_duration,
            "store_cleartext":   info.password_policy.store_cleartext,
        } if info.password_policy else None,
        "risk": {
            "score": info.risk_score,
            "level": info.risk_level.value,
            "vulnerabilities": [
                {
                    "name":         v.name,
                    "severity":     v.severity.value,
                    "score":        v.score,
                    "mitre_id":     v.mitre_id,
                    "mitre_name":   v.mitre_name,
                    "cve":          v.cve,
                    "description":  v.description,
                    "evidence":     v.evidence,
                    "remediation":  v.remediation,
                }
                for v in info.vulnerabilities
            ],
        },
        "nmap": {
            "open_ports":   info.nmap_info.open_ports,
            "scripts":      info.nmap_info.scripts,
        } if info.nmap_info else None,
        "errors":   info.errors,
        "warnings": info.warnings,
    }

# ═══════════════════════════════════════════════════════════════
#   EXPORT — HTML
# ═══════════════════════════════════════════════════════════════

def _to_html(info: SMBTarget) -> str:
    d = _to_json_dict(info)
    risk_clr = {
        "LOW":      "#27ae60",
        "MEDIUM":   "#f39c12",
        "HIGH":     "#e67e22",
        "CRITICAL": "#e74c3c",
    }
    rc = risk_clr.get(d["risk"]["level"], "#95a5a6")

    def badge(sev: str) -> str:
        bg = risk_clr.get(sev, "#555")
        return (f"<span style='background:{bg};color:#fff;"
                f"padding:2px 8px;border-radius:4px;font-size:12px'>{sev}</span>")

    def smb_flag(enabled: bool, yes_label: str = "Enabled",
                 no_label: str = "Disabled",
                 yes_color: str = "#27ae60",
                 no_color: str = "#e74c3c") -> str:
        if enabled:
            return f"<span style='color:{yes_color}'>{yes_label}</span>"
        return f"<span style='color:{no_color}'>{no_label}</span>"

    def _mitre_link(v):
        mid = v.get("mitre_id", "")
        if not mid:
            return ""
        url = "https://attack.mitre.org/techniques/" + mid.replace(".", "/")
        return f"<a href='{url}' style='color:#58a6ff' target='_blank'>{mid}</a>"

    vuln_rows = "".join(
        f"""<tr>
          <td>{badge(v['severity'])}</td>
          <td><strong>{v['name']}</strong>
              {"<br><small style='color:#888'>" + v['description'] + "</small>"
               if v.get('description') else ""}</td>
          <td style='font-size:12px;color:#a0c4ff'>
              {_mitre_link(v)}
              {f"<br><small>{v.get('mitre_name','')}</small>" if v.get("mitre_name") else ""}
          </td>
          <td style='font-size:12px;color:#ccc'>
              {f"<code style='background:#0f3460;padding:2px 6px;border-radius:3px;color:#e74c3c'>{v.get('cve','')}</code>" if v.get('cve') else ""}
          </td>
          <td style='font-size:12px'>{v.get('remediation','') or ''}</td>
        </tr>"""
        for v in d["risk"]["vulnerabilities"]
    )

    user_rows = "".join(
        f"""<tr>
          <td style='font-family:monospace;color:#58a6ff'>{u['rid']}</td>
          <td>{u['name']}</td>
          <td>{"<span style='color:#e74c3c'>✔ ADMIN</span>" if u['is_admin'] else
               "<span style='color:#ff7b72'>✔ DA</span>" if u['is_domain_admin'] else ""}</td>
          <td>{"<span style='color:#8b949e'>Disabled</span>" if u['is_disabled'] else
               "<span style='color:#e67e22'>Locked</span>" if u['is_locked'] else
               "<span style='color:#27ae60'>Active</span>"}</td>
          <td style='font-size:11px;color:#888'>{"PWD_NEVER_EXPIRES" if u.get("pwd_never_expires") else ""}</td>
        </tr>"""
        for u in d["users"][:50]
    )

    share_rows = "".join(
        f"""<tr>
          <td>{s['name']}</td>
          <td style='color:#888'>{s['type']}</td>
          <td>{"<span style='color:#e74c3c'>READ+WRITE ⚠</span>" if s['access']=='read_write' else
               "<span style='color:#e67e22'>WRITE ⚠</span>"     if s['access']=='write'      else
               "<span style='color:#27ae60'>READ</span>"          if s['access']=='read'       else
               "<span style='color:#888'>NONE</span>"}</td>
          <td style='font-size:12px;color:#888'>{s['comment']}</td>
          <td style='font-size:11px;color:#555'>
              {"[DFS]" if s['is_dfs'] else ""}
              {"[HIDDEN]" if s['is_hidden'] else ""}
          </td>
        </tr>"""
        for s in d["shares"]
    )

    pp = d.get("password_policy") or {}
    pol_html = ""
    if pp:
        pol_html = f"""
<div class='card'><h2>Password Policy</h2>
  <div class='kv'>
    <div class='kv-item'><div class='kv-key'>Min Length</div>
      <div class='kv-val' style='color:{"#e74c3c" if pp.get("min_length",0)<8 else "#27ae60"}'>
      {pp.get("min_length","—")}</div></div>
    <div class='kv-item'><div class='kv-key'>History</div>
      <div class='kv-val'>{pp.get("history","—")}</div></div>
    <div class='kv-item'><div class='kv-key'>Complexity</div>
      <div class='kv-val' style='color:{"#27ae60" if pp.get("complexity") else "#e74c3c"}'>
      {"Yes" if pp.get("complexity") else "No ⚠"}</div></div>
    <div class='kv-item'><div class='kv-key'>Lockout</div>
      <div class='kv-val' style='color:{"#27ae60" if pp.get("lockout_threshold") else "#e74c3c"}'>
      {pp.get("lockout_threshold") or "None ⚠"}</div></div>
    <div class='kv-item'><div class='kv-key'>Cleartext</div>
      <div class='kv-val' style='color:{"#e74c3c" if pp.get("store_cleartext") else "#27ae60"}'>
      {"YES — CRITICAL!" if pp.get("store_cleartext") else "No"}</div></div>
  </div></div>"""

    nmap_html = ""
    nmap_data = d.get("nmap")
    if nmap_data and nmap_data.get("scripts"):
        scripts_rows = "".join(
            f"<tr><td style='font-family:monospace;color:#58a6ff'>{k}</td>"
            f"<td style='font-size:12px'>{v}</td></tr>"
            for k, v in nmap_data["scripts"].items()
        )
        nmap_html = f"""
<div class='card'><h2>Nmap Results</h2>
  <table><tr><th>Script</th><th>Output</th></tr>{scripts_rows}</table></div>"""

    return f"""<!DOCTYPE html>
<html lang='en'><head><meta charset='UTF-8'>
<meta name='viewport' content='width=device-width,initial-scale=1'>
<title>Overlord — {d['target']['ip']}</title>
<style>
  *{{box-sizing:border-box}}
  body{{font-family:'Segoe UI',system-ui,sans-serif;background:#0d1117;
        color:#e6edf3;margin:0;padding:24px;font-size:14px}}
  .card{{background:#161b22;border:1px solid #30363d;border-radius:10px;
         padding:20px;margin-bottom:18px;box-shadow:0 2px 12px rgba(0,0,0,.4)}}
  h1{{color:#39c5cf;margin:0 0 4px;font-size:22px}}
  h2{{color:#a0c4ff;border-bottom:1px solid #21262d;padding-bottom:8px;
       font-size:16px;margin-top:0}}
  .badge{{display:inline-block;padding:3px 10px;border-radius:12px;
          font-weight:700;font-size:12px;color:#fff;background:{rc}}}
  table{{width:100%;border-collapse:collapse;margin-top:10px}}
  th{{background:#0f3460;color:#a0c4ff;padding:8px;text-align:left;font-size:13px}}
  td{{padding:7px 8px;border-bottom:1px solid #21262d;font-size:13px;vertical-align:top}}
  tr:hover td{{background:#1c2128}}
  .kv{{display:flex;gap:10px;flex-wrap:wrap;margin-top:10px}}
  .kv-item{{background:#0f3460;border-radius:6px;padding:10px 14px;min-width:150px}}
  .kv-key{{font-size:10px;color:#a0c4ff;text-transform:uppercase;letter-spacing:.5px}}
  .kv-val{{font-weight:700;color:#fff;margin-top:4px}}
  .score-ring{{display:inline-block;width:72px;height:72px;border-radius:50%;
               border:6px solid {rc};line-height:60px;text-align:center;
               font-size:18px;font-weight:700;color:{rc}}}
  footer{{color:#444;text-align:center;margin-top:24px;font-size:12px;
          border-top:1px solid #21262d;padding-top:16px}}
  a{{color:#58a6ff}}
  @media(max-width:600px){{body{{padding:12px}}.kv-item{{min-width:120px}}}}
</style></head><body>

<div class='card'>
  <h1>🦉 Overlord — SMB Security Report</h1>
  <div style='color:#8b949e;font-size:13px;margin-top:4px'>
    Generated {d['timestamp'][:19]} &nbsp;|&nbsp; {DEVELOPER} &nbsp;|&nbsp;
    <a href='https://{WEBSITE}' target='_blank'>{WEBSITE}</a>
  </div>
</div>

<div class='card'><h2>Target</h2>
  <div class='kv'>
    <div class='kv-item'><div class='kv-key'>IP</div>
      <div class='kv-val'>{d['target']['ip']}</div></div>
    <div class='kv-item'><div class='kv-key'>Hostname</div>
      <div class='kv-val'>{d['target']['hostname'] or '—'}</div></div>
    <div class='kv-item'><div class='kv-key'>Domain</div>
      <div class='kv-val'>{d['target']['netbios_domain'] or '—'}</div></div>
    <div class='kv-item'><div class='kv-key'>OS</div>
      <div class='kv-val'>{d['target']['os'] or '—'}</div></div>
    <div class='kv-item'><div class='kv-key'>Domain Controller</div>
      <div class='kv-val' style='color:{"#e74c3c" if d["target"]["is_domain_controller"] else "#27ae60"}'>
      {"Yes ⚠" if d['target']['is_domain_controller'] else 'No'}</div></div>
    <div class='kv-item'><div class='kv-key'>Domain SID</div>
      <div class='kv-val' style='font-size:11px;font-family:monospace'>
      {(d['target']['domain_sid'] or '—')[:36]}</div></div>
  </div></div>

<div class='card'><h2>Risk Assessment</h2>
  <div style='display:flex;align-items:center;gap:20px;flex-wrap:wrap'>
    <div class='score-ring'>{d['risk']['score']}</div>
    <div>
      <div>Overall Risk: <span class='badge'>{d['risk']['level']}</span></div>
      <div style='color:#8b949e;font-size:12px;margin-top:6px'>
        {len(d['risk']['vulnerabilities'])} finding(s) identified
      </div>
    </div>
  </div>
  <table style='margin-top:16px'>
    <tr><th>Severity</th><th>Finding</th><th>MITRE ATT&amp;CK</th>
        <th>CVE</th><th>Remediation</th></tr>
    {vuln_rows}
  </table></div>

<div class='card'><h2>SMB Configuration</h2>
  <div class='kv'>
    <div class='kv-item'><div class='kv-key'>SMBv1</div>
      <div class='kv-val'>
      {smb_flag(d['smb']['smbv1'], "Enabled ⚠", "Disabled", "#e74c3c", "#27ae60")}
      </div></div>
    <div class='kv-item'><div class='kv-key'>SMBv2</div>
      <div class='kv-val'>{smb_flag(d['smb']['smbv2'], "Enabled", "—")}</div></div>
    <div class='kv-item'><div class='kv-key'>SMBv3</div>
      <div class='kv-val'>{smb_flag(d['smb']['smbv3'], "Enabled", "—")}</div></div>
    <div class='kv-item'><div class='kv-key'>Signing</div>
      <div class='kv-val'>
      {smb_flag(d['smb']['signing'], "Required", "Not Required ⚠", "#27ae60", "#e74c3c")}
      </div></div>
    <div class='kv-item'><div class='kv-key'>NTLM Relay</div>
      <div class='kv-val'>
      {smb_flag(d['smb']['relay_possible'], "Possible ⚠", "No", "#e74c3c", "#27ae60")}
      </div></div>
    <div class='kv-item'><div class='kv-key'>Null Session</div>
      <div class='kv-val'>
      {smb_flag(d['sessions']['null_session'], "Allowed ⚠", "No", "#e74c3c", "#27ae60")}
      </div></div>
    <div class='kv-item'><div class='kv-key'>Guest Access</div>
      <div class='kv-val'>
      {smb_flag(d['sessions']['guest_access'], "Enabled ⚠", "No", "#e74c3c", "#27ae60")}
      </div></div>
  </div></div>

<div class='card'><h2>Users ({len(d['users'])})</h2>
  <table>
    <tr><th>RID</th><th>Username</th><th>Privilege</th>
        <th>Status</th><th>Flags</th></tr>
    {user_rows}
  </table></div>

<div class='card'><h2>Shares ({len(d['shares'])})</h2>
  <table>
    <tr><th>Name</th><th>Type</th><th>Access</th>
        <th>Comment</th><th>Flags</th></tr>
    {share_rows}
  </table></div>

{pol_html}
{nmap_html}

<footer>
  Overlord {VERSION} &nbsp;|&nbsp; {DEVELOPER} &nbsp;|&nbsp;
  <a href='https://{WEBSITE}'>{WEBSITE}</a> &nbsp;|&nbsp;
  Scan duration: {d['scan_seconds']:.2f}s
</footer>
</body></html>"""

# ═══════════════════════════════════════════════════════════════
#   EXPORT — PLAIN TEXT
# ═══════════════════════════════════════════════════════════════

def _to_txt(info: SMBTarget) -> str:
    d    = _to_json_dict(info)
    sep  = "─" * 60 + "\n"
    out  = [f"OVERLORD {VERSION} — SMB Security Report\n",
            f"Generated : {d['timestamp'][:19]}\n",
            f"Developer : {DEVELOPER} | {WEBSITE}\n",
            sep,
            f"TARGET\n",
            f"  IP         : {d['target']['ip']}\n",
            f"  Hostname   : {d['target']['hostname'] or '—'}\n",
            f"  Domain     : {d['target']['netbios_domain'] or '—'}\n",
            f"  OS         : {d['target']['os'] or '—'}\n",
            f"  Domain SID : {d['target']['domain_sid'] or '—'}\n",
            f"  DC         : {'Yes' if d['target']['is_domain_controller'] else 'No'}\n",
            sep,
            f"RISK: {d['risk']['score']}/100 — {d['risk']['level']}\n\n",
            ]
    for v in d["risk"]["vulnerabilities"]:
        out.append(f"  [{v['severity']:<10}] {v['name']}\n")
        if v.get("mitre_id"):
            out.append(f"               MITRE: {v['mitre_id']} — {v.get('mitre_name','')}\n")
        if v.get("cve"):
            out.append(f"               CVE:   {v['cve']}\n")
        if v.get("remediation"):
            out.append(f"               Fix:   {v['remediation']}\n")
        out.append("\n")
    out.append(sep)
    out.append(f"SMB: v1={'Yes' if d['smb']['smbv1'] else 'No'}  "
               f"v2={'Yes' if d['smb']['smbv2'] else 'No'}  "
               f"v3={'Yes' if d['smb']['smbv3'] else 'No'}  "
               f"signing={'Yes' if d['smb']['signing'] else 'No'}  "
               f"relay={'Yes' if d['smb']['relay_possible'] else 'No'}\n")
    out.append(sep)
    out.append(f"USERS ({len(d['users'])})\n")
    for u in d["users"]:
        flags = ("  [ADMIN]" if u["is_admin"] else "") + \
                ("  [DISABLED]" if u["is_disabled"] else "") + \
                ("  [LOCKED]" if u["is_locked"] else "")
        out.append(f"  {u['name']:<24} {u['rid']}{flags}\n")
    out.append(sep)
    out.append(f"SHARES ({len(d['shares'])})\n")
    for s in d["shares"]:
        out.append(f"  {s['name']:<20} [{s['type']}]  access={s['access']}\n")
    return "".join(out)

# ═══════════════════════════════════════════════════════════════
#   SAVE RESULTS
# ═══════════════════════════════════════════════════════════════

def save_results(info: SMBTarget, output_dir: str,
                 save_txt: bool = True) -> List[str]:
    os.makedirs(output_dir, exist_ok=True)
    safe_ip = info.ip.replace(".", "_").replace(":", "_")
    ts      = ts_compact()
    base    = os.path.join(output_dir, f"overlord_{safe_ip}_{ts}")
    saved:  List[str] = []

    # JSON
    jpath = base + ".json"
    with open(jpath, "w", encoding="utf-8") as f:
        json.dump(_to_json_dict(info), f, indent=2, ensure_ascii=False)
    saved.append(jpath)

    # HTML
    hpath = base + ".html"
    with open(hpath, "w", encoding="utf-8") as f:
        f.write(_to_html(info))
    saved.append(hpath)

    # TXT
    if save_txt:
        tpath = base + ".txt"
        with open(tpath, "w", encoding="utf-8") as f:
            f.write(_to_txt(info))
        saved.append(tpath)

    return saved

# ═══════════════════════════════════════════════════════════════
#   REPORT DIFF
# ═══════════════════════════════════════════════════════════════

def _diff_reports(d1: Dict, d2: Dict):
    """Print a comparison between two JSON scan reports."""
    ip1 = d1["target"]["ip"]
    ip2 = d2["target"]["ip"]
    ts1 = d1["timestamp"][:19]
    ts2 = d2["timestamp"][:19]
    print_header(f"Scan Comparison  [{ip1}  vs  {ip2}]")

    def _changed(key: str, v1: Any, v2: Any):
        if v1 != v2:
            print("  " + color("│", C.YELLOW) + "  " +
                  color(key.ljust(24), C.CYAN) +
                  color(str(v1), C.DIM) + color("  →  ", C.YELLOW) +
                  color(str(v2), C.WHITE))

    section(f"Risk  [{ts1}  →  {ts2}]")
    _changed("Score",       d1["risk"]["score"],     d2["risk"]["score"])
    _changed("Level",       d1["risk"]["level"],     d2["risk"]["level"])
    _changed("Findings",    len(d1["risk"]["vulnerabilities"]),
                            len(d2["risk"]["vulnerabilities"]))

    section("SMB Configuration")
    for key in ["smbv1","smbv2","smbv3","signing","relay_possible"]:
        _changed(key, d1["smb"].get(key), d2["smb"].get(key))

    section("Users")
    u1 = {u["name"] for u in d1["users"]}
    u2 = {u["name"] for u in d2["users"]}
    for n in sorted(u2 - u1): ok(f"New user:     {n}")
    for n in sorted(u1 - u2): err(f"Removed user: {n}")

    section("Shares")
    s1 = {s["name"] for s in d1["shares"]}
    s2 = {s["name"] for s in d2["shares"]}
    for n in sorted(s2 - s1): ok(f"New share:     {n}")
    for n in sorted(s1 - s2): err(f"Removed share: {n}")

    print()
