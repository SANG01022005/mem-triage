#!/usr/bin/env python3
"""
mem_triage.py — Memory Forensics Fast Triage Pipeline
=====================================================
Tác giả  : NGÔ VĂN SANG (bổ sung pipeline)
Mô tả    : Extract toàn bộ IP/Domain từ memory dump bằng Volatility 3,
           bulk-check Threat Intelligence (VirusTotal, AbuseIPDB),
           xuất báo cáo HTML + JSON để map ngược lại vào memory.

Cách dùng:
    python3 mem_triage.py -f hihihaha.dmp --vt-key YOUR_VT_API_KEY
    python3 mem_triage.py -f hihihaha.dmp --vt-key KEY --abuseipdb-key KEY2
    python3 mem_triage.py -f hihihaha.dmp --vt-key KEY --no-report   # chỉ JSON
"""

import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path

# ─────────────────────────────────────────────────────────────────────────────
# CẤU HÌNH
# ─────────────────────────────────────────────────────────────────────────────
VOLATILITY_BIN = "vol"          # hoặc "python3 /opt/volatility3/vol.py"
VT_API_URL     = "https://www.virustotal.com/api/v3"
ABUSE_API_URL  = "https://api.abuseipdb.com/api/v2/check"

# Regex patterns
RE_IPV4   = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
)
RE_DOMAIN = re.compile(
    r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)'
    r'+(?:com|net|org|info|biz|tv|io|co|xyz|ru|cn|uk|de|fr|br|in|'
    r'gov|edu|mil|int|museum|jobs|mobi|name|pro|tel|travel|local)\b',
    re.IGNORECASE
)

# Dải IP private/loopback/reserved — bỏ qua khi check TI
PRIVATE_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("255.255.255.255/32"),
]

# Các domain hệ thống không cần check
WHITELIST_DOMAINS = {
    "microsoft.com", "windowsupdate.com", "windows.com",
    "msftncsi.com", "msedge.net", "live.com", "bing.com",
    "google.com", "gstatic.com", "googleapis.com",
}


# ─────────────────────────────────────────────────────────────────────────────
# BƯỚC 1: CHẠY VOLATILITY — Extract tất cả IP/Domain từ nhiều plugin
# ─────────────────────────────────────────────────────────────────────────────

VOLATILITY_PLUGINS = [
    # Network connections (quan trọng nhất)
    ("windows.netstat",    ["windows.netstat"]),
    ("windows.netscan",    ["windows.netscan"]),
    # Strings toàn bộ memory (rộng nhất, chậm nhất)
    # ("windows.strings",  ["windows.strings"]),  # Bỏ comment nếu muốn full scan
    # Process list để map PID
    ("windows.pslist",     ["windows.pslist"]),
    ("windows.cmdline",    ["windows.cmdline"]),
]

def run_volatility(dump_file: str, plugin_args: list[str]) -> str:
    """Chạy một plugin Volatility và trả về stdout."""
    cmd = [VOLATILITY_BIN, "-f", dump_file] + plugin_args
    print(f"  [VOL] {' '.join(cmd)}")
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=300
        )
        return result.stdout
    except subprocess.TimeoutExpired:
        print(f"  [WARN] Timeout: {plugin_args[0]}")
        return ""
    except FileNotFoundError:
        print(f"  [ERROR] Không tìm thấy '{VOLATILITY_BIN}'. Kiểm tra lại cài đặt Volatility.")
        return ""


def extract_from_volatility(dump_file: str) -> dict:
    """
    Chạy tất cả plugin và extract IP/Domain.
    Trả về dict: { 'ip': {ip: [source, ...]}, 'domain': {domain: [source, ...]} }
    """
    ip_sources     = defaultdict(set)   # ip → set of plugin/context
    domain_sources = defaultdict(set)
    pid_map        = {}                 # PID → process name

    for plugin_name, plugin_args in VOLATILITY_PLUGINS:
        print(f"\n[*] Chạy plugin: {plugin_name}")
        output = run_volatility(dump_file, plugin_args)

        if not output:
            continue

        # ── Parse PID map từ pslist ──
        if "pslist" in plugin_name:
            for line in output.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    pid_map[int(parts[1])] = parts[0]
            continue

        # ── Extract IP ──
        for match in RE_IPV4.finditer(output):
            ip_str = match.group()
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                if not any(ip_obj in net for net in PRIVATE_RANGES):
                    # Lấy context: tìm tên process gần nhất trên dòng đó
                    line_start = output.rfind('\n', 0, match.start()) + 1
                    line_end   = output.find('\n', match.end())
                    context_line = output[line_start:line_end].strip()[:120]
                    ip_sources[ip_str].add(f"{plugin_name}: {context_line}")
            except ValueError:
                pass

        # ── Extract Domain ──
        for match in RE_DOMAIN.finditer(output):
            domain = match.group().lower()
            # Bỏ qua domain trong whitelist và domain quá ngắn
            if any(domain.endswith(w) for w in WHITELIST_DOMAINS):
                continue
            if len(domain) < 5:
                continue
            line_start   = output.rfind('\n', 0, match.start()) + 1
            line_end     = output.find('\n', match.end())
            context_line = output[line_start:line_end].strip()[:120]
            domain_sources[domain].add(f"{plugin_name}: {context_line}")

    return {
        "ip":      {k: list(v) for k, v in ip_sources.items()},
        "domain":  {k: list(v) for k, v in domain_sources.items()},
        "pid_map": pid_map,
    }


# ─────────────────────────────────────────────────────────────────────────────
# BƯỚC 2: BULK EXTRACT TỪ STRINGS (không cần Volatility — nhanh hơn)
# ─────────────────────────────────────────────────────────────────────────────

def extract_from_strings(dump_file: str) -> dict:
    """
    Dùng `strings` trực tiếp trên dump file — nhanh hơn nhiều so với Volatility.
    Phù hợp khi muốn quét nhanh lần đầu (triage mode).
    """
    print("\n[*] Chạy strings scan trên toàn bộ dump (fast triage mode)...")
    ip_sources     = defaultdict(set)
    domain_sources = defaultdict(set)

    try:
        # strings -a: scan toàn bộ, -n 6: chuỗi tối thiểu 6 ký tự
        result = subprocess.run(
            ["strings", "-a", "-n", "6", dump_file],
            capture_output=True, text=True, errors="replace", timeout=600
        )
        raw = result.stdout
    except FileNotFoundError:
        print("  [WARN] 'strings' không có sẵn, bỏ qua bước này.")
        return {"ip": {}, "domain": {}}
    except subprocess.TimeoutExpired:
        print("  [WARN] strings timeout (file quá lớn), dùng partial output.")
        raw = ""

    for match in RE_IPV4.finditer(raw):
        ip_str = match.group()
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if not any(ip_obj in net for net in PRIVATE_RANGES):
                ip_sources[ip_str].add("strings_scan")
        except ValueError:
            pass

    for match in RE_DOMAIN.finditer(raw):
        domain = match.group().lower()
        if any(domain.endswith(w) for w in WHITELIST_DOMAINS):
            continue
        if len(domain) < 5:
            continue
        domain_sources[domain].add("strings_scan")

    return {
        "ip":     {k: list(v) for k, v in ip_sources.items()},
        "domain": {k: list(v) for k, v in domain_sources.items()},
    }


# ─────────────────────────────────────────────────────────────────────────────
# BƯỚC 3: THREAT INTELLIGENCE — VirusTotal + AbuseIPDB
# ─────────────────────────────────────────────────────────────────────────────

def vt_check_ip(ip: str, api_key: str) -> dict:
    """Check một IP trên VirusTotal."""
    import urllib.request
    url = f"{VT_API_URL}/ip_addresses/{ip}"
    req = urllib.request.Request(url, headers={"x-apikey": api_key})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read())
        stats = data.get("data", {}).get("attributes", {}) \
                    .get("last_analysis_stats", {})
        malicious  = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total      = sum(stats.values()) or 1
        country    = data.get("data", {}).get("attributes", {}).get("country", "?")
        return {
            "malicious":  malicious,
            "suspicious": suspicious,
            "total":      total,
            "country":    country,
            "verdict":    "MALICIOUS" if malicious > 3
                          else "SUSPICIOUS" if malicious > 0 or suspicious > 2
                          else "CLEAN",
        }
    except Exception as e:
        return {"error": str(e), "verdict": "ERROR"}


def vt_check_domain(domain: str, api_key: str) -> dict:
    """Check một domain trên VirusTotal."""
    import urllib.request
    url = f"{VT_API_URL}/domains/{domain}"
    req = urllib.request.Request(url, headers={"x-apikey": api_key})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read())
        stats = data.get("data", {}).get("attributes", {}) \
                    .get("last_analysis_stats", {})
        malicious  = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total      = sum(stats.values()) or 1
        return {
            "malicious":  malicious,
            "suspicious": suspicious,
            "total":      total,
            "verdict":    "MALICIOUS" if malicious > 3
                          else "SUSPICIOUS" if malicious > 0 or suspicious > 2
                          else "CLEAN",
        }
    except Exception as e:
        return {"error": str(e), "verdict": "ERROR"}


def abuseipdb_check(ip: str, api_key: str) -> dict:
    """Check IP trên AbuseIPDB."""
    import urllib.request, urllib.parse
    params = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": "90"})
    url = f"{ABUSE_API_URL}?{params}"
    req = urllib.request.Request(
        url, headers={"Key": api_key, "Accept": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read())
        score = data.get("data", {}).get("abuseConfidenceScore", 0)
        return {
            "abuse_score": score,
            "verdict":     "MALICIOUS" if score > 50 else
                           "SUSPICIOUS" if score > 10 else "CLEAN",
        }
    except Exception as e:
        return {"error": str(e)}


def bulk_ti_check(iocs: dict, vt_key: str, abuse_key: str = None,
                  delay: float = 15.0) -> dict:
    """
    Bulk check tất cả IP và domain.
    delay: giây chờ giữa các request (VT free tier = 4 req/min → 15s/req)
    """
    results = {}
    all_ips     = list(iocs.get("ip", {}).keys())
    all_domains = list(iocs.get("domain", {}).keys())

    total = len(all_ips) + len(all_domains)
    print(f"\n[*] Bắt đầu TI check: {len(all_ips)} IPs + {len(all_domains)} domains")
    print(f"    Estimated time (free tier): ~{int(total * delay / 60)} phút")

    done = 0
    for ip in all_ips:
        done += 1
        print(f"  [{done}/{total}] VT check IP: {ip}")
        vt_result = vt_check_ip(ip, vt_key)
        results[ip] = {"type": "ip", "vt": vt_result, "sources": iocs["ip"][ip]}
        if abuse_key:
            results[ip]["abuseipdb"] = abuseipdb_check(ip, abuse_key)
        # Tổng hợp verdict
        verdicts = [vt_result.get("verdict", "CLEAN")]
        if abuse_key and "verdict" in results[ip].get("abuseipdb", {}):
            verdicts.append(results[ip]["abuseipdb"]["verdict"])
        results[ip]["final_verdict"] = (
            "MALICIOUS"  if "MALICIOUS"  in verdicts else
            "SUSPICIOUS" if "SUSPICIOUS" in verdicts else
            "CLEAN"
        )
        time.sleep(delay)

    for domain in all_domains:
        done += 1
        print(f"  [{done}/{total}] VT check domain: {domain}")
        vt_result = vt_check_domain(domain, vt_key)
        results[domain] = {
            "type": "domain", "vt": vt_result, "sources": iocs["domain"][domain]
        }
        results[domain]["final_verdict"] = vt_result.get("verdict", "CLEAN")
        time.sleep(delay)

    return results


# ─────────────────────────────────────────────────────────────────────────────
# BƯỚC 4: XUẤT KẾT QUẢ
# ─────────────────────────────────────────────────────────────────────────────

def print_summary(results: dict):
    """In tóm tắt ra terminal."""
    malicious  = {k: v for k, v in results.items() if v.get("final_verdict") == "MALICIOUS"}
    suspicious = {k: v for k, v in results.items() if v.get("final_verdict") == "SUSPICIOUS"}

    print("\n" + "="*70)
    print("  KẾT QUẢ TRIAGE — THREAT INTELLIGENCE SUMMARY")
    print("="*70)
    print(f"  Tổng IOC đã check : {len(results)}")
    print(f"  🔴 MALICIOUS       : {len(malicious)}")
    print(f"  🟡 SUSPICIOUS      : {len(suspicious)}")
    print(f"  🟢 CLEAN           : {len(results) - len(malicious) - len(suspicious)}")
    print("="*70)

    if malicious:
        print("\n🔴 MALICIOUS IOCs:")
        for ioc, data in malicious.items():
            vt = data.get("vt", {})
            print(f"  [{data['type'].upper()}] {ioc}")
            print(f"    VT: {vt.get('malicious',0)}/{vt.get('total','?')} engines | "
                  f"Country: {vt.get('country','?')}")
            print(f"    Nguồn trong memory: {', '.join(data['sources'][:2])}")

    if suspicious:
        print("\n🟡 SUSPICIOUS IOCs:")
        for ioc, data in suspicious.items():
            vt = data.get("vt", {})
            print(f"  [{data['type'].upper()}] {ioc} — "
                  f"VT: {vt.get('malicious',0)}/{vt.get('total','?')}")


def save_json(results: dict, output_path: str):
    """Lưu kết quả JSON để import vào SIEM hoặc xử lý tiếp."""
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    print(f"\n[+] JSON saved: {output_path}")


def generate_html_report(results: dict, dump_file: str, output_path: str):
    """Tạo HTML report đẹp để share."""
    malicious  = {k: v for k, v in results.items() if v.get("final_verdict") == "MALICIOUS"}
    suspicious = {k: v for k, v in results.items() if v.get("final_verdict") == "SUSPICIOUS"}
    clean      = {k: v for k, v in results.items() if v.get("final_verdict") == "CLEAN"}

    rows = ""
    for ioc, data in sorted(results.items(),
                            key=lambda x: {"MALICIOUS":0,"SUSPICIOUS":1,"CLEAN":2,"ERROR":3}
                                          .get(x[1].get("final_verdict","ERROR"), 3)):
        verdict = data.get("final_verdict", "ERROR")
        vt = data.get("vt", {})
        badge_color = {"MALICIOUS":"#ff4444","SUSPICIOUS":"#ffaa00","CLEAN":"#00cc66","ERROR":"#888"}.get(verdict,"#888")
        sources_html = "<br>".join(data.get("sources", [])[:3])
        rows += f"""
        <tr>
          <td><span class="badge" style="background:{badge_color}">{verdict}</span></td>
          <td><code>{ioc}</code></td>
          <td>{data.get('type','?').upper()}</td>
          <td>{vt.get('malicious','-')}/{vt.get('total','-')}</td>
          <td>{vt.get('country','-')}</td>
          <td class="source-col">{sources_html}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<title>Memory Triage Report — {Path(dump_file).name}</title>
<style>
  :root {{
    --bg: #0d1117; --surface: #161b22; --border: #30363d;
    --text: #e6edf3; --muted: #8b949e;
    --red: #ff4444; --yellow: #ffaa00; --green: #00cc66;
    --accent: #58a6ff;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: 'Consolas','Courier New',monospace; padding: 32px; }}
  h1 {{ font-size: 1.4rem; color: var(--accent); margin-bottom: 4px; }}
  .meta {{ color: var(--muted); font-size: 0.82rem; margin-bottom: 28px; }}
  .stats {{ display: flex; gap: 16px; margin-bottom: 28px; }}
  .stat-box {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 16px 24px; text-align: center; }}
  .stat-box .num {{ font-size: 2rem; font-weight: 700; }}
  .stat-box .lbl {{ font-size: 0.75rem; color: var(--muted); margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.82rem; }}
  th {{ background: var(--surface); color: var(--muted); padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border); position: sticky; top: 0; }}
  td {{ padding: 9px 12px; border-bottom: 1px solid #21262d; vertical-align: top; }}
  tr:hover td {{ background: #1c2128; }}
  code {{ background: #21262d; padding: 2px 6px; border-radius: 4px; font-size: 0.8rem; word-break: break-all; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 0.72rem; font-weight: 700; color: #000; }}
  .source-col {{ font-size: 0.72rem; color: var(--muted); max-width: 320px; }}
  .filter-bar {{ margin-bottom: 16px; display: flex; gap: 8px; }}
  .filter-btn {{ background: var(--surface); border: 1px solid var(--border); color: var(--text); padding: 6px 14px; border-radius: 6px; cursor: pointer; font-size: 0.8rem; }}
  .filter-btn.active {{ border-color: var(--accent); color: var(--accent); }}
  input[type=search] {{ background: var(--surface); border: 1px solid var(--border); color: var(--text); padding: 6px 12px; border-radius: 6px; font-size: 0.82rem; width: 260px; }}
</style>
</head>
<body>
<h1>⚡ Memory Triage — Threat Intelligence Report</h1>
<div class="meta">
  File: <strong>{Path(dump_file).name}</strong> &nbsp;|&nbsp;
  Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')} &nbsp;|&nbsp;
  Total IOCs: {len(results)}
</div>

<div class="stats">
  <div class="stat-box"><div class="num" style="color:var(--red)">{len(malicious)}</div><div class="lbl">MALICIOUS</div></div>
  <div class="stat-box"><div class="num" style="color:var(--yellow)">{len(suspicious)}</div><div class="lbl">SUSPICIOUS</div></div>
  <div class="stat-box"><div class="num" style="color:var(--green)">{len(clean)}</div><div class="lbl">CLEAN</div></div>
  <div class="stat-box"><div class="num" style="color:var(--accent)">{len(results)}</div><div class="lbl">TOTAL</div></div>
</div>

<div class="filter-bar">
  <button class="filter-btn active" onclick="filterTable('ALL')">All</button>
  <button class="filter-btn" onclick="filterTable('MALICIOUS')" style="color:var(--red)">🔴 Malicious</button>
  <button class="filter-btn" onclick="filterTable('SUSPICIOUS')" style="color:var(--yellow)">🟡 Suspicious</button>
  <button class="filter-btn" onclick="filterTable('CLEAN')" style="color:var(--green)">🟢 Clean</button>
  <input type="search" placeholder="Search IOC..." oninput="searchTable(this.value)">
</div>

<table id="iocTable">
  <thead><tr>
    <th>Verdict</th><th>IOC</th><th>Type</th>
    <th>VT Score</th><th>Country</th><th>Source in Memory</th>
  </tr></thead>
  <tbody>{rows}</tbody>
</table>

<script>
function filterTable(verdict) {{
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  event.target.classList.add('active');
  document.querySelectorAll('#iocTable tbody tr').forEach(row => {{
    row.style.display = (verdict === 'ALL' || row.cells[0].innerText.includes(verdict)) ? '' : 'none';
  }});
}}
function searchTable(q) {{
  q = q.toLowerCase();
  document.querySelectorAll('#iocTable tbody tr').forEach(row => {{
    row.style.display = row.innerText.toLowerCase().includes(q) ? '' : 'none';
  }});
}}
</script>
</body></html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"[+] HTML report saved: {output_path}")


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Memory Forensics Fast Triage — IP/Domain TI Pipeline"
    )
    parser.add_argument("-f",   "--file",         required=True, help="Path to memory dump file")
    parser.add_argument("--vt-key",               required=True, help="VirusTotal API key")
    parser.add_argument("--abuseipdb-key",        default=None,  help="AbuseIPDB API key (optional)")
    parser.add_argument("--mode", choices=["fast","full"], default="fast",
                        help="fast=strings scan only | full=Volatility plugins (mặc định: fast)")
    parser.add_argument("--delay", type=float, default=15.0,
                        help="Giây delay giữa các API call (mặc định 15s cho VT free tier)")
    parser.add_argument("--no-report", action="store_true", help="Không tạo HTML report")
    parser.add_argument("-o", "--output-dir", default=".", help="Thư mục lưu output")
    args = parser.parse_args()

    if not Path(args.file).exists():
        print(f"[ERROR] Không tìm thấy file: {args.file}")
        sys.exit(1)

    os.makedirs(args.output_dir, exist_ok=True)
    stem = Path(args.file).stem
    ts   = datetime.utcnow().strftime("%Y%m%d_%H%M%S")

    print(f"""
╔══════════════════════════════════════════════════════╗
║   mem_triage.py — Memory Forensics Fast Triage      ║
║   File  : {args.file:<42}║
║   Mode  : {args.mode:<42}║
╚══════════════════════════════════════════════════════╝""")

    # ── Extract IOCs ──
    if args.mode == "fast":
        iocs = extract_from_strings(args.file)
        # Luôn bổ sung thêm từ Volatility netstat/netscan
        print("\n[*] Bổ sung từ Volatility netstat/netscan...")
        for plugin_name, plugin_args in [
            ("windows.netstat", ["windows.netstat"]),
            ("windows.netscan", ["windows.netscan"]),
        ]:
            output = run_volatility(args.file, plugin_args)
            for match in RE_IPV4.finditer(output):
                ip_str = match.group()
                try:
                    if not any(ipaddress.ip_address(ip_str) in n for n in PRIVATE_RANGES):
                        iocs["ip"].setdefault(ip_str, []).append(f"vol:{plugin_name}")
                except ValueError:
                    pass
            for match in RE_DOMAIN.finditer(output):
                d = match.group().lower()
                if not any(d.endswith(w) for w in WHITELIST_DOMAINS) and len(d) >= 5:
                    iocs["domain"].setdefault(d, []).append(f"vol:{plugin_name}")
    else:
        iocs = extract_from_volatility(args.file)

    print(f"\n[+] Extracted: {len(iocs['ip'])} unique public IPs, "
          f"{len(iocs['domain'])} unique domains")

    if not iocs["ip"] and not iocs["domain"]:
        print("[!] Không tìm thấy IOC nào. Kiểm tra lại file dump.")
        sys.exit(0)

    # Lưu IOC raw
    ioc_path = Path(args.output_dir) / f"{stem}_{ts}_iocs_raw.json"
    with open(ioc_path, "w") as f:
        json.dump(iocs, f, indent=2)
    print(f"[+] Raw IOCs saved: {ioc_path}")

    # ── TI Check ──
    ti_results = bulk_ti_check(
        iocs, args.vt_key, args.abuseipdb_key, delay=args.delay
    )

    # ── Output ──
    print_summary(ti_results)

    json_path = Path(args.output_dir) / f"{stem}_{ts}_ti_results.json"
    save_json(ti_results, str(json_path))

    if not args.no_report:
        html_path = Path(args.output_dir) / f"{stem}_{ts}_report.html"
        generate_html_report(ti_results, args.file, str(html_path))

    # ── Quick lookup ngược lại memory ──
    malicious_iocs = [k for k, v in ti_results.items()
                      if v.get("final_verdict") == "MALICIOUS"]
    if malicious_iocs:
        print("\n[*] Gợi ý câu lệnh Volatility để điều tra sâu hơn:")
        for ioc in malicious_iocs[:5]:
            print(f"  # Tìm '{ioc}' trong processes:")
            print(f"  strings pid.*.dmp | grep -i '{ioc}'")
            print(f"  vol -f {args.file} windows.netscan | grep '{ioc}'")

    print("\n[✓] Hoàn thành triage pipeline.")


if __name__ == "__main__":
    main()
