#!/usr/bin/env python3
"""
mem_triage.py — Memory Forensics Fast Triage Pipeline
=====================================================
Tác giả  : NGÔ VĂN SANG
Phiên bản: 2.0 — strings-first approach

Tư duy:
    strings scan toàn bộ dump  →  bắt được TẤT CẢ IP/domain từng tồn tại trong RAM
    Volatility plugins  →  chỉ bổ sung CONTEXT (PID, process name)
"""
import argparse, ipaddress, json, os, re, subprocess, sys, time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

VOLATILITY_BIN = "vol"
VT_API_URL     = "https://www.virustotal.com/api/v3"
ABUSE_API_URL  = "https://api.abuseipdb.com/api/v2/check"

RE_IPV4 = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
)
RE_DOMAIN = re.compile(
    r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)'
    r'+(?:com|net|org|info|biz|tv|io|co|xyz|ru|cn|uk|de|fr|br|in|jp|kr|'
    r'gov|edu|mil|int|museum|jobs|mobi|name|pro|tel|travel|local|'
    r'online|site|club|shop|app|dev|cloud|live|media|news|tech)\b',
    re.IGNORECASE
)

PRIVATE_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"), ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"), ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("100.64.0.0/10"),  # Shared address space RFC 6598
    ipaddress.ip_network("192.0.2.0/24"),   # TEST-NET-1 RFC 5737
    ipaddress.ip_network("198.51.100.0/24"),# TEST-NET-2 RFC 5737
    ipaddress.ip_network("203.0.113.0/24"), # TEST-NET-3 RFC 5737
    ipaddress.ip_network("255.255.255.255/32"),
]

# ── OID PREFIXES ─────────────────────────────────────────────────────────────
# Các chuỗi dạng x.x.x.x trong memory thường là OID (Object Identifier)
# của SNMP, X.509 certificate, PKIX — KHÔNG phải IP thật
#
# Cách nhận biết: OID bắt đầu bằng 1.2, 1.3, 2.5 theo chuẩn ITU-T / ISO
#   1.3.6.1.x.x  → SNMP MIB OID
#   2.5.4.x      → X.500 Attribute (CN, OU, O, C trong certificate)
#   2.5.29.x     → X.509v3 Extension (SAN, KeyUsage, CRL...)
#   1.2.840.x    → PKCS / RSA OID
#   5.5.7.x      → id-pkix (PKIX certificate extensions)
#   5.7.x.x      → id-smime (S/MIME)
OID_PREFIXES = (
    "1.2.", "1.3.", "2.5.", "2.16.",    # ITU-T / ISO OID gốc
    "5.5.", "5.7.", "5.4.",             # PKIX / S/MIME / X.500
    "3.6.",                             # 3.6.1.x — fragment của 1.3.6.1
)

# IP bị VT flag nhầm (false positive nổi tiếng)
# Thêm vào đây nếu gặp trong thực tế
KNOWN_FP_IPS = {
    "12.12.12.12",     # Test/documentation IP
    "64.64.64.64",     # Akamai CDN — VT flag nhầm
    "50.50.50.50",     # Test IP — VT flag nhầm
    "8.8.8.8",         # Google DNS
    "8.8.4.4",         # Google DNS
    "1.1.1.1",         # Cloudflare DNS
    "9.9.9.9",         # Quad9 DNS
}

# ── WHITELIST DOMAIN ─────────────────────────────────────────────────────────
WHITELIST_DOMAINS = {
    # Microsoft / MSN
    "microsoft.com","windowsupdate.com","windows.com","msftncsi.com",
    "msedge.net","live.com","bing.com","msn.com","hotmail.com",
    "office.com","office365.com","outlook.com","skype.com",
    "s-msn.com","msecnd.net","microsoft.net",
    # Google
    "google.com","gstatic.com","googleapis.com","googlevideo.com",
    "googleusercontent.com","google-analytics.com","doubleclick.net",
    # CDN lớn
    "apple.com","icloud.com","akamai.com","akamaiedge.net",
    "cloudflare.com","cloudfront.net","fastly.net","amazonaws.com",
    "hwcdn.net",
    # Certificate Authorities — nằm trong SSL cert handshake còn trong RAM
    "digicert.com","verisign.com","symantec.com","comodo.com",
    "letsencrypt.org","globalsign.com","entrust.com","entrust.net",
    "sectigo.com","startcom.org","usertrust.com","thawte.com",
    # Standard / Schema bodies — nằm trong XML namespace của Office/ODF
    "w3.org","ietf.org","iana.org","iso.org","pkix.org",
    "oasis-open.org","purl.org","openoffice.org","sun.com",
    "rfc-editor.org",
    # AV
    "avast.com","avg.com","kaspersky.com","mcafee.com","norton.com",
    # News / media thông thường (browser cache còn trong RAM)
    "lemonde.fr","lemde.fr","telerama.fr","lacentrale.fr",
    "facebook.com","twitter.com","youtube.com","wikipedia.org",
    "yahoo.com","yimg.com",
    # Analytics / CDN measurement
    "chartbeat.net","cedexis.com","cedexis-radar.net","cedexis.org",
    "atdmt.com","visualrevenue.com",
    # Misc noise từ browser cache
    "careerbuilder.fr","logic-immo.com","assurland.com",
    "cyberciti.biz","01net.com","ciao.fr",
    "asp.net",
    # CDN / media platforms bình thường
    "edgecastcdn.net","edgecast.com","tumblr.com","gravatar.com",
    "wordpress.com","wp.com","fbcdn.net","fbcdn.com",
    "macromedia.com","adobe.com","adobedtm.com",
    "mediaplex.com","coveritlive.com","feedburner.com",
    "sourceforge.net","freedesktop.org","gnu.org","openssl.org",
    "python.org","mozilla.org","openwrt.org",
    # News / portal Brazil/Pháp
    "uol.com.br","terra.com.br","aufeminin.com","figaro.fr",
    "huffingtonpost.fr","nolife-tv.com","rencontre.fr",
    # Analytics / ad tech
    "menlook.com","ligatus.com","poliris.com","piximedia.com",
    "neowebcar.com","reserver1essai.com","edarling.fr",
    "nsatc.net","cdngp.net","gccdn.net","cedexis.net",
    # Fragments hay bị tách từ URL dài
    "monde.fr",
    # Analytics / ad tracking thông thường
    "googleadservices.com","googlesyndication.com","googletagmanager.com",
    "doubleclick.net","scorecardresearch.com","quantserve.com",
    "xiti.com","weborama.fr","eulerian.net","ezakus.net",
    "rfihub.com","serving-sys.com","poliris.com","2mdn.net",
    "estat.com","visuels.poliris.com",
    # Office / productivity suites
    "libreoffice.org","documentfoundation.org","vmware.com",
    "xmlsoap.org","microsofttranslator.com",
    # Misc news/media
    "huffingtonpost.fr","figaro.fr","root-me.org","dajobe.org",
    "free.fr","hotmail.fr","lighttpd.net",
}

def is_private(ip_str):
    try:
        obj = ipaddress.ip_address(ip_str)
        return any(obj in net for net in PRIVATE_RANGES)
    except ValueError:
        return True

def is_false_positive_ip(ip_str):
    """
    Trả về True nếu chuỗi trông như IP nhưng thực ra là OID hoặc artifact.
    Logic theo thứ tự từ nhanh → chậm.
    """
    # 1. Private / reserved
    if is_private(ip_str):
        return True

    parts = ip_str.split(".")

    # 2. Known false positive IPs
    if ip_str in KNOWN_FP_IPS:
        return True

    # 3. OID prefix — pattern phổ biến nhất trong memory dump
    if ip_str.startswith(OID_PREFIXES):
        return True

    # 3. Octet có giá trị 0 ở vị trí bất kỳ trừ octet cuối
    #    IP thật hiếm khi có octet = 0 ở giữa (trừ 8.8.8.0/24 subnet)
    #    nhưng OID / version string thì hay có dạng x.0.0.0
    zeros = sum(1 for p in parts if p == "0")
    if zeros >= 2:
        return True

    # 4. Pattern x.x.0.0 (subnet mask hoặc version string)
    if parts[2] == "0" and parts[3] == "0":
        return True

    # 5. Octet đầu tiên quá nhỏ (< 8) — thực tế hầu hết là OID fragment
    #    Ngoại lệ: 8.8.8.8 (Google DNS) hợp lệ nên threshold là 8
    if int(parts[0]) < 8:
        return True

    # 6. Tất cả octet < 16 VÀ octet đầu <= 6 → OID (1.3.6.1, 2.5.4.3...)
    #    Điều kiện kép để không lọc nhầm 8.8.8.8 (first=8 > 6 → giữ lại)
    if int(parts[0]) <= 6 and all(int(p) < 16 for p in parts):
        return True

    return False

def is_whitelisted(domain):
    domain = domain.lower()

    # 1. Khớp trực tiếp hoặc subdomain
    if any(domain == w or domain.endswith("." + w) for w in WHITELIST_DOMAINS):
        return True

    # 2. Artifact URL-encoding: số đứng đầu + domain whitelisted
    #    "2fwww.lemonde.fr" → %2F + www.lemonde.fr  → loại
    #    "20monde.fr"       → %20 + monde.fr         → loại
    #    "1entrust.net"     → artifact               → loại
    # Artifact URL-encoding: số đứng đầu + domain
    # "2fwww.lemonde.fr" = %2F + www.lemonde.fr → loại
    # "1entrust.net"     = 1 + entrust.net → loại
    # "20monde.fr"       = %20 + monde.fr  → loại
    # "4yourcsecret.co.tv" = 4 + UNKNOWN domain → GIỮ
    m = re.match(r'^\d+([a-zA-Z].*)', domain)
    if m:
        rest = m.group(1)
        # Bỏ hex prefix: "f" trong "2f" (URL encode /), "e","a","b","c","d"
        # Chỉ strip 'f' (hex của %2F = /) — không strip a-e vì dễ nhầm domain thật
        if len(rest) > 1 and rest[0] == 'f' and rest[1] != '.':
            rest = rest[1:]
        rest = rest.lstrip('.').removeprefix('www.')
        if rest and any(rest == w or rest.endswith('.' + w) for w in WHITELIST_DOMAINS):
            return True

    # 3. Java package / XML namespace bị nhận nhầm thành domain
    #    "com.sun.star.io", "lcom.sun.star.io", "org.apache.xml"
    if re.match(r'^[a-z]{0,3}(com|org|net|io)\.[a-z]{2,15}\.[a-z]{2,15}', domain):
        return True

    # 4. Domain fragment quá ngắn (bị cắt từ URL dài)
    parts = domain.split(".")
    if len(parts) == 2 and len(parts[0]) <= 5:
        return True

    # 5. .NET / programming namespace bị regex bắt nhầm
    #    "system.net", "system.io", "vnd.sun.star.media"
    DOT_NET_NAMESPACES = {
        "system.net","system.io","system.web","system.xml",
        "system.data","system.text","system.linq","system.collections",
        "microsoft.live","microsoft.windows","microsoft.mediacenter",
        "vnd.sun.star","msg.msg","pdd.executable","unity.get.binary",
    }
    if any(domain == ns or domain.startswith(ns + ".") for ns in DOT_NET_NAMESPACES):
        return True

    # 6. TLD-only fragment (cắt từ URL)
    #    "finances.fr", "femmes.fr", "automobile.fr" — fragment 1 từ
    if len(parts) == 2 and len(parts[0]) <= 12 and parts[1] in ("fr","de","br","cn","ru","co","tv","info","net","org","io","media"):
        # Giữ lại nếu là domain lạ dài (có thể là C2)
        if len(parts[0]) >= 8 and not parts[0].isalpha():
            return False  # domain ngẫu nhiên có số → đáng ngờ, giữ lại
        return True

    return False


# ── Worker function — chạy ngoài class để multiprocessing có thể pickle ──────
def _regex_worker(batch: list) -> tuple:
    """
    Xử lý một batch dòng text, trả về (ip_counts, domain_counts).
    Chạy trong process riêng → thoát khỏi GIL → true parallelism.

    Tại sao multiprocessing thay vì threading:
      Python GIL (Global Interpreter Lock) chặn 2 threads chạy Python bytecode
      cùng lúc → threading không giúp gì cho CPU-bound regex.
      multiprocessing tạo process riêng, mỗi process có GIL riêng → thật sự song song.
    """
    ip_counts     = defaultdict(int)
    domain_counts = defaultdict(int)
    for line in batch:
        for m in RE_IPV4.finditer(line):
            ip = m.group()
            if not is_false_positive_ip(ip):
                ip_counts[ip] += 1
        for m in RE_DOMAIN.finditer(line):
            d = m.group().lower()
            if not is_whitelisted(d) and len(d) >= 7:
                domain_counts[d] += 1
    return dict(ip_counts), dict(domain_counts)


# ── BƯỚC 1: strings scan toàn bộ dump ──────────────────────────────────────
def extract_via_strings(dump_file: str, workers: int = 0) -> tuple:
    """
    Multi-process pipeline tối ưu cho file dump lớn.

    Kiến trúc:
    ┌──────────────┐  pipe  ┌─────────────────────┐  queue  ┌──────────────────────┐
    │  strings -a  │───────►│  grep pre-filter    │────────►│  N regex workers     │
    │  (I/O bound) │        │  (kernel space,fast)│  batch  │  (multiprocessing)   │
    └──────────────┘        └─────────────────────┘         └──────────┬───────────┘
                                                                        │ merge counts
                                                                        ▼
                                                              ip_freq, domain_freq

    Tại sao từng tầng:
      strings  : đọc raw bytes → extract printable strings (nhanh nhất có thể)
      grep     : loại 97% dòng noise ở kernel space trước khi vào Python
      workers  : Python GIL chặn threading → dùng multiprocessing để regex song song
      BATCH_SIZE: gửi theo lô thay vì từng dòng → giảm IPC overhead ~100x

    Hiệu năng ước tính (file 4GB):
      Single-thread (cũ) : ~15 phút
      grep + 1 worker    : ~4  phút  (grep loại noise)
      grep + 4 workers   : ~2  phút  (true parallel regex)
    """
    import multiprocessing
    from concurrent.futures import ProcessPoolExecutor

    # Auto-detect số CPU nếu không chỉ định
    cpu_count = multiprocessing.cpu_count()
    if workers <= 0:
        # Để 1 core cho strings + grep, còn lại cho regex workers
        workers = max(1, cpu_count - 1)

    BATCH_SIZE = 5_000  # Số dòng mỗi batch gửi cho worker

    dump_size = os.path.getsize(dump_file) / (1024**3)
    print(f"\n[STRINGS] Quét memory dump ({dump_size:.1f} GB) | {workers} workers | batch={BATCH_SIZE:,}")
    print( "          Pipeline: strings → grep → multiprocess regex")

    ip_freq     = defaultdict(int)
    domain_freq = defaultdict(int)

    # ── Stage 1: strings | grep ──
    try:
        p_strings = subprocess.Popen(
            ["strings", "-a", "-n", "6", dump_file],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
        )
        p_grep = subprocess.Popen(
            ["grep", "-Ea", r"([0-9]{1,3}\.){2}|([a-zA-Z0-9-]+\.){2}[a-zA-Z]{2,}"],
            stdin=p_strings.stdout,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
        )
        p_strings.stdout.close()
    except FileNotFoundError as e:
        print(f"[ERROR] Thiếu: {e}. Cài: sudo apt install binutils grep")
        sys.exit(1)

    # ── Stage 2: đọc output grep → chia batch → gửi cho workers ──
    futures  = []
    batch    = []
    total_lines = 0

    with ProcessPoolExecutor(max_workers=workers) as executor:
        for raw_line in p_grep.stdout:
            try:
                line = raw_line.decode("utf-8", errors="replace").rstrip()
            except Exception:
                continue

            batch.append(line)
            total_lines += 1

            if total_lines % 200_000 == 0:
                print(f"          ... {total_lines:,} lines | "
                      f"IPs: {len(ip_freq)} | Domains: {len(domain_freq)} | "
                      f"pending batches: {len(futures)}")

            # Khi batch đủ lớn → submit cho worker
            if len(batch) >= BATCH_SIZE:
                futures.append(executor.submit(_regex_worker, batch))
                batch = []

                # Thu kết quả từ các future đã xong để tránh memory bloat
                done = [f for f in futures if f.done()]
                for f in done:
                    ip_c, dom_c = f.result()
                    for ip, cnt in ip_c.items():
                        ip_freq[ip] += cnt
                    for d, cnt in dom_c.items():
                        domain_freq[d] += cnt
                futures = [f for f in futures if not f.done()]

        # Batch cuối
        if batch:
            futures.append(executor.submit(_regex_worker, batch))

        # Chờ tất cả worker hoàn thành
        for f in futures:
            ip_c, dom_c = f.result()
            for ip, cnt in ip_c.items():
                ip_freq[ip] += cnt
            for d, cnt in dom_c.items():
                domain_freq[d] += cnt

    p_grep.wait()
    p_strings.wait()

    print(f"          Hoàn tất: {total_lines:,} candidates | "
          f"{len(ip_freq)} public IPs | {len(domain_freq)} domains\n")

    return dict(ip_freq), dict(domain_freq)


# ── BƯỚC 2: Volatility context (chỉ bổ sung PID/process) ──────────────────
def enrich_with_volatility(dump_file, known_ips, known_domains):
    """Chạy Volatility để biết IOC nào thuộc process nào — KHÔNG tìm IOC mới."""
    context = defaultdict(set)
    for plugin_args in [["windows.netstat"],["windows.netscan"],["windows.cmdline"]]:
        pname = plugin_args[0]
        print(f"  [VOL] {pname}...")
        try:
            r = subprocess.run(
                [VOLATILITY_BIN, "-f", dump_file] + plugin_args,
                capture_output=True, text=True, timeout=300
            )
            for line in r.stdout.splitlines():
                for m in RE_IPV4.finditer(line):
                    ip = m.group()
                    if ip in known_ips and not is_false_positive_ip(ip):
                        context[ip].add(f"{pname}: {line.strip()[:100]}")
                for m in RE_DOMAIN.finditer(line):
                    d = m.group().lower()
                    if d in known_domains:
                        context[d].add(f"{pname}: {line.strip()[:100]}")
        except (subprocess.TimeoutExpired, FileNotFoundError):
            continue
    return {k: list(v) for k, v in context.items()}


# ── BƯỚC 3: TI Check ───────────────────────────────────────────────────────
def _vt_verdict(mal, sus):
    """
    Ngưỡng verdict — hạ xuống để nhạy hơn:
      mal >= 1 → MALICIOUS  (thay vì > 3 như trước)
      sus >= 1 → SUSPICIOUS
    Lý do: VT free tier chỉ check ~70 engines, 1 engine flag = đáng điều tra
    """
    if mal >= 1:
        return "MALICIOUS"
    if sus >= 1:
        return "SUSPICIOUS"
    return "CLEAN"

# Global rate limiter — bảo vệ ở tầng thấp nhất
# Đảm bảo KHÔNG BAO GIỜ gọi VT quá 1 req/MIN_INTERVAL giây
# dù code bên ngoài có bug hay threading vô tình gọi đồng thời
_vt_last_call = [0.0]
_vt_call_lock = __import__("threading").Lock()
MIN_INTERVAL  = 15.0  # VT free tier: 4 req/phút = 1 req/15s

def _vt_request(url, api_key, retries=3):
    """Gọi VT API với hard rate limit + retry khi bị 429."""
    import urllib.request, urllib.error

    # Hard rate limit: đảm bảo ít nhất MIN_INTERVAL giây giữa các request
    with _vt_call_lock:
        elapsed = time.time() - _vt_last_call[0]
        if elapsed < MIN_INTERVAL:
            time.sleep(MIN_INTERVAL - elapsed)
        _vt_last_call[0] = time.time()

    req = urllib.request.Request(url, headers={"x-apikey": api_key})
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return json.loads(r.read()), None
        except urllib.error.HTTPError as e:
            body = e.read().decode(errors="replace")
            if e.code == 429:
                wait = 60 * (attempt + 1)
                print(f"    [RATE LIMIT] Quota tạm thời bị block. Chờ {wait}s...")
                print(f"    Nguyên nhân: gọi API quá nhanh trước đó.")
                time.sleep(wait)
                continue
            elif e.code == 404:
                return None, "NOT_FOUND"
            elif e.code == 401:
                print("    [ERROR] API key không hợp lệ hoặc hết quota ngày!")
                return None, f"HTTP_{e.code}"
            else:
                return None, f"HTTP_{e.code}: {body[:80]}"
        except Exception as e:
            return None, str(e)
    return None, "MAX_RETRIES"

def vt_check_ip(ip, api_key):
    data, err = _vt_request(f"{VT_API_URL}/ip_addresses/{ip}", api_key)
    if err:
        return {"error": err, "verdict": "ERROR", "malicious": 0, "total": 0}
    attr  = data.get("data", {}).get("attributes", {})
    stats = attr.get("last_analysis_stats", {})
    mal   = stats.get("malicious", 0)
    sus   = stats.get("suspicious", 0)
    total = sum(stats.values()) or 1
    verdict = _vt_verdict(mal, sus)
    # In chi tiết để dễ debug
    flag = "🔴" if verdict=="MALICIOUS" else "🟡" if verdict=="SUSPICIOUS" else "🟢"
    print(f"    {flag} VT: {mal}/{total} malicious | country={attr.get('country','?')} | {verdict}")
    return {
        "malicious": mal, "suspicious": sus, "total": total,
        "country":   attr.get("country", "?"),
        "owner":     attr.get("as_owner", "?"),
        "verdict":   verdict,
    }

def vt_check_domain(domain, api_key):
    data, err = _vt_request(f"{VT_API_URL}/domains/{domain}", api_key)
    if err:
        return {"error": err, "verdict": "ERROR", "malicious": 0, "total": 0}
    attr  = data.get("data", {}).get("attributes", {})
    stats = attr.get("last_analysis_stats", {})
    mal   = stats.get("malicious", 0)
    sus   = stats.get("suspicious", 0)
    total = sum(stats.values()) or 1
    verdict = _vt_verdict(mal, sus)
    flag = "🔴" if verdict=="MALICIOUS" else "🟡" if verdict=="SUSPICIOUS" else "🟢"
    print(f"    {flag} VT: {mal}/{total} malicious | {verdict}")
    return {
        "malicious": mal, "suspicious": sus, "total": total,
        "verdict":   verdict,
    }

def abuseipdb_check(ip, api_key):
    import urllib.request, urllib.parse
    url = f"{ABUSE_API_URL}?{urllib.parse.urlencode({'ipAddress':ip,'maxAgeInDays':'90'})}"
    req = urllib.request.Request(url, headers={"Key":api_key,"Accept":"application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.loads(r.read())
        score = data.get("data",{}).get("abuseConfidenceScore",0)
        return {"abuse_score":score,
                "verdict":"MALICIOUS" if score>50 else "SUSPICIOUS" if score>10 else "CLEAN"}
    except Exception as e:
        return {"error":str(e)}

def bulk_ti_check(ip_freq, domain_freq, vol_context, vt_key, abuse_key=None,
                  delay=15.0, top_n=0, threads=0):
    sorted_ips     = sorted(ip_freq.items(),     key=lambda x: x[1], reverse=True)
    sorted_domains = sorted(domain_freq.items(), key=lambda x: x[1], reverse=True)

    if top_n > 0:
        sorted_ips     = sorted_ips[:top_n]
        sorted_domains = sorted_domains[:top_n]
        print(f"[TI] Top-{top_n} mode: chỉ check IOC xuất hiện nhiều nhất")

    total = len(sorted_ips) + len(sorted_domains)
    print(f"[TI] Check {len(sorted_ips)} IPs + {len(sorted_domains)} domains")
    print(f"     Ước tính: ~{int(total*delay/60)} phút (free tier {delay}s/req)")
    print(f"     Tip: --delay 1 nếu có VT Premium\n")

    results = {}
    done    = 0

    for ip, freq in sorted_ips:
        done += 1
        print(f"  [{done:3d}/{total}] IP {ip:20s} freq={freq:4d}")
        vt = vt_check_ip(ip, vt_key)
        entry = {"type": "ip", "frequency": freq, "vt": vt,
                 "vol_context": vol_context.get(ip, [])}
        if abuse_key:
            entry["abuseipdb"] = abuseipdb_check(ip, abuse_key)
        verdicts = [vt.get("verdict", "CLEAN")]
        if abuse_key:
            verdicts.append(entry.get("abuseipdb", {}).get("verdict", "CLEAN"))
        entry["final_verdict"] = ("MALICIOUS" if "MALICIOUS" in verdicts
                                  else "SUSPICIOUS" if "SUSPICIOUS" in verdicts else "CLEAN")
        results[ip] = entry
        time.sleep(delay)

    for domain, freq in sorted_domains:
        done += 1
        print(f"  [{done:3d}/{total}] Domain {domain:35s} freq={freq}")
        vt = vt_check_domain(domain, vt_key)
        results[domain] = {"type": "domain", "frequency": freq, "vt": vt,
                           "vol_context": vol_context.get(domain, []),
                           "final_verdict": vt.get("verdict", "CLEAN")}
        time.sleep(delay)

    return results


# ── BƯỚC 4: Output ─────────────────────────────────────────────────────────
def print_summary(results):
    mal = {k:v for k,v in results.items() if v.get("final_verdict")=="MALICIOUS"}
    sus = {k:v for k,v in results.items() if v.get("final_verdict")=="SUSPICIOUS"}
    print("\n"+"="*68)
    print("  KẾT QUẢ — THREAT INTELLIGENCE SUMMARY")
    print("="*68)
    print(f"  Tổng IOC: {len(results)}  |  🔴 {len(mal)} MALICIOUS  |  🟡 {len(sus)} SUSPICIOUS  |  🟢 {len(results)-len(mal)-len(sus)} CLEAN")
    print("="*68)
    if mal:
        print("\n🔴 MALICIOUS:")
        for ioc, d in sorted(mal.items(), key=lambda x:x[1].get("frequency",0), reverse=True):
            vt = d.get("vt",{})
            print(f"  [{d['type'].upper()}] {ioc}")
            print(f"    Tần suất RAM: {d.get('frequency','?')} lần | VT: {vt.get('malicious',0)}/{vt.get('total','?')}")
            if d.get("vol_context"): print(f"    Process: {d['vol_context'][0][:80]}")
    if sus:
        print("\n🟡 SUSPICIOUS:")
        for ioc, d in sus.items():
            vt = d.get("vt",{})
            print(f"  [{d['type'].upper()}] {ioc} — VT: {vt.get('malicious',0)}/{vt.get('total','?')}")

def generate_html_report(results, dump_file, output_path):
    mal = {k:v for k,v in results.items() if v.get("final_verdict")=="MALICIOUS"}
    sus = {k:v for k,v in results.items() if v.get("final_verdict")=="SUSPICIOUS"}
    cln = {k:v for k,v in results.items() if v.get("final_verdict")=="CLEAN"}
    order = {"MALICIOUS":0,"SUSPICIOUS":1,"CLEAN":2,"ERROR":3}
    rows = ""
    for ioc, d in sorted(results.items(), key=lambda x:order.get(x[1].get("final_verdict","ERROR"),3)):
        verdict = d.get("final_verdict","ERROR")
        vt      = d.get("vt",{})
        freq    = d.get("frequency",0)
        ctx     = "<br>".join(d.get("vol_context",[])[:2]) or "<span style='color:#555'>—</span>"
        badge   = {"MALICIOUS":"#ff4444","SUSPICIOUS":"#ffaa00","CLEAN":"#00cc66","ERROR":"#888"}.get(verdict,"#888")
        fc      = "#ff6666" if freq>100 else "#ffaa55" if freq>20 else "#8b949e"
        fw      = "700" if freq>20 else "400"
        rows   += f'<tr data-verdict="{verdict}"><td><span class="badge" style="background:{badge}">{verdict}</span></td><td><code>{ioc}</code></td><td>{d.get("type","?").upper()}</td><td style="color:{fc};font-weight:{fw}">{freq:,}</td><td>{vt.get("malicious","-")}/{vt.get("total","-")}</td><td>{vt.get("country") or vt.get("owner") or "—"}</td><td class="ctx">{ctx}</td></tr>\n'

    html = f"""<!DOCTYPE html><html lang="vi"><head><meta charset="UTF-8">
<title>mem_triage v2 — {Path(dump_file).name}</title>
<style>
:root{{--bg:#0d1117;--sf:#161b22;--br:#30363d;--tx:#e6edf3;--mu:#8b949e;--acc:#58a6ff}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:var(--bg);color:var(--tx);font-family:'Consolas','Courier New',monospace;padding:28px}}
h1{{font-size:1.25rem;color:var(--acc);margin-bottom:3px}}
.meta{{color:var(--mu);font-size:.78rem;margin-bottom:20px}}
.stats{{display:flex;gap:10px;margin-bottom:18px;flex-wrap:wrap}}
.sb{{background:var(--sf);border:1px solid var(--br);border-radius:8px;padding:12px 20px;text-align:center}}
.sb .n{{font-size:1.8rem;font-weight:700}}.sb .l{{font-size:.7rem;color:var(--mu);margin-top:3px}}
.note{{background:#1c2128;border:1px solid var(--br);border-left:3px solid var(--acc);padding:9px 14px;border-radius:5px;font-size:.76rem;color:var(--mu);margin-bottom:18px}}
table{{width:100%;border-collapse:collapse;font-size:.78rem}}
th{{background:var(--sf);color:var(--mu);padding:8px 10px;text-align:left;border-bottom:1px solid var(--br);position:sticky;top:0;z-index:1}}
td{{padding:7px 10px;border-bottom:1px solid #21262d;vertical-align:top}}
tr:hover td{{background:#1c2128}}
code{{background:#21262d;padding:2px 5px;border-radius:3px;word-break:break-all}}
.badge{{display:inline-block;padding:2px 7px;border-radius:4px;font-size:.68rem;font-weight:700;color:#000}}
.ctx{{font-size:.68rem;color:var(--mu);max-width:280px}}
.ctrl{{display:flex;gap:7px;margin-bottom:12px;flex-wrap:wrap;align-items:center}}
.fb{{background:var(--sf);border:1px solid var(--br);color:var(--tx);padding:4px 12px;border-radius:5px;cursor:pointer;font-size:.76rem}}
.fb.on{{border-color:var(--acc);color:var(--acc)}}
input[type=search]{{background:var(--sf);border:1px solid var(--br);color:var(--tx);padding:4px 10px;border-radius:5px;font-size:.76rem;width:200px}}
</style></head><body>
<h1>⚡ mem_triage v2.0 — strings-first Threat Intelligence Report</h1>
<div class="meta">Dump: <strong>{Path(dump_file).name}</strong> &nbsp;|&nbsp; {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} &nbsp;|&nbsp; {len(results)} IOCs checked</div>
<div class="note">📌 <strong>Method:</strong> strings -a scan toàn bộ RAM → bắt TẤT CẢ IP/domain (kể cả kết nối đã đóng, C2 ẩn trong binary). Frequency = số lần xuất hiện trong dump. Volatility chỉ bổ sung context PID/process.</div>
<div class="stats">
<div class="sb"><div class="n" style="color:#ff4444">{len(mal)}</div><div class="l">MALICIOUS</div></div>
<div class="sb"><div class="n" style="color:#ffaa00">{len(sus)}</div><div class="l">SUSPICIOUS</div></div>
<div class="sb"><div class="n" style="color:#00cc66">{len(cln)}</div><div class="l">CLEAN</div></div>
<div class="sb"><div class="n" style="color:var(--acc)">{len(results)}</div><div class="l">TOTAL</div></div>
</div>
<div class="ctrl">
<button class="fb on" onclick="flt('ALL',this)">All</button>
<button class="fb" onclick="flt('MALICIOUS',this)" style="color:#ff4444">🔴 Malicious</button>
<button class="fb" onclick="flt('SUSPICIOUS',this)" style="color:#ffaa00">🟡 Suspicious</button>
<button class="fb" onclick="flt('CLEAN',this)" style="color:#00cc66">🟢 Clean</button>
<input type="search" placeholder="Search IOC..." oninput="srch(this.value)">
</div>
<table id="t"><thead><tr>
<th>Verdict</th><th>IOC</th><th>Type</th><th>Frequency↓</th><th>VT Score</th><th>Country/Owner</th><th>Process Context (Volatility)</th>
</tr></thead><tbody>{rows}</tbody></table>
<script>
function flt(v,btn){{document.querySelectorAll('.fb').forEach(b=>b.classList.remove('on'));btn.classList.add('on');document.querySelectorAll('#t tbody tr').forEach(r=>{{r.style.display=(v==='ALL'||r.dataset.verdict===v)?'':'none'}})}}
function srch(q){{q=q.toLowerCase();document.querySelectorAll('#t tbody tr').forEach(r=>{{r.style.display=r.innerText.toLowerCase().includes(q)?'':'none'}})}}
</script></body></html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"[+] HTML report: {output_path}")


# ── MAIN ───────────────────────────────────────────────────────────────────
def main():
    p = argparse.ArgumentParser(description="mem_triage v2 — strings-first memory TI pipeline")
    p.add_argument("-f","--file",          required=True,
                        help="File dump để strings scan (pid dump hoặc full dump)")
    p.add_argument("--vol-file",           default=None,
                        help="Full system dump cho Volatility khi -f la pid dump")
    p.add_argument("--vt-key",             required=True)
    p.add_argument("--abuseipdb-key",      default=None)
    p.add_argument("--no-vol",             action="store_true", help="Bỏ qua Volatility")
    p.add_argument("--top",                type=int, default=0,  help="Chỉ check top N IOC (0=tất cả)")
    p.add_argument("--delay",              type=float, default=15.0,
                        help="Delay giữa API calls (15s=free tier, 1s=premium)")
    p.add_argument("--threads",            type=int,   default=0,
                        help="Threads TI check (0=auto: 4 free/10 premium)")
    p.add_argument("--no-report",          action="store_true")
    p.add_argument("-o","--output-dir",    default="./results")
    args = p.parse_args()

    if not Path(args.file).exists():
        print(f"[ERROR] Không tìm thấy: {args.file}"); sys.exit(1)

    os.makedirs(args.output_dir, exist_ok=True)
    stem = Path(args.file).stem
    ts   = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    print("""
╔══════════════════════════════════════════════════════════╗
║   mem_triage v2.0 — strings-first approach              ║
║   strings scan ALL RAM → enrich với Volatility context  ║
║   → Bulk TI check → HTML report                         ║
╚══════════════════════════════════════════════════════════╝""")

    # 1. strings scan — nguồn chính
    ip_freq, domain_freq = extract_via_strings(args.file)
    print(f"[+] {len(ip_freq):,} public IPs | {len(domain_freq):,} domains found in RAM")

    # Lưu raw IOC
    raw_path = Path(args.output_dir) / f"{stem}_{ts}_iocs_raw.json"
    with open(raw_path,"w") as f:
        json.dump({
            "ips":     dict(sorted(ip_freq.items(),     key=lambda x:x[1],reverse=True)),
            "domains": dict(sorted(domain_freq.items(), key=lambda x:x[1],reverse=True)),
        }, f, indent=2)

    # Xuất text list
    with open(Path(args.output_dir)/f"{stem}_{ts}_ips.txt","w") as f:
        f.write("\n".join(sorted(ip_freq,key=ip_freq.get,reverse=True)))
    with open(Path(args.output_dir)/f"{stem}_{ts}_domains.txt","w") as f:
        f.write("\n".join(sorted(domain_freq,key=domain_freq.get,reverse=True)))
    print(f"[+] Raw lists saved to {args.output_dir}/")

    # 2. Volatility context — bổ sung
    # Nếu -f là pid dump, dùng --vol-file (full dump) để Volatility lấy kernel structures
    # Nếu không có --vol-file, fallback về -f
    vol_context = {}
    if not args.no_vol:
        vol_source = args.vol_file if args.vol_file else args.file
        if args.vol_file:
            if not Path(args.vol_file).exists():
                print(f"[WARN] --vol-file không tìm thấy: {args.vol_file}, bỏ qua Volatility")
                vol_source = None
            else:
                print(f"\n[VOL] Mapping IOCs → processes (strings={Path(args.file).name}, vol={Path(args.vol_file).name})")
        else:
            print("\n[VOL] Mapping IOCs to processes (context only)...")
        if vol_source:
            vol_context = enrich_with_volatility(vol_source, set(ip_freq), set(domain_freq))
            print(f"[+] Got process context for {len(vol_context)} IOCs")

    # 3. TI check
    ti_results = bulk_ti_check(
        ip_freq, domain_freq, vol_context,
        args.vt_key, args.abuseipdb_key,
        delay=args.delay, top_n=args.top, threads=args.threads
    )

    # 4. Output
    print_summary(ti_results)
    with open(Path(args.output_dir)/f"{stem}_{ts}_ti_results.json","w") as f:
        json.dump(ti_results, f, indent=2, ensure_ascii=False)

    if not args.no_report:
        html_path = Path(args.output_dir)/f"{stem}_{ts}_report.html"
        generate_html_report(ti_results, args.file, str(html_path))
        print(f"\n[!] Mở report: firefox {html_path}")

    mal_iocs = [k for k,v in ti_results.items() if v.get("final_verdict")=="MALICIOUS"]
    if mal_iocs:
        vol_f = args.vol_file if args.vol_file else args.file
        print(f"\n[!] {len(mal_iocs)} MALICIOUS IOC — follow-up commands:")
        for ioc in mal_iocs[:3]:
            print(f"  vol -f {vol_f} windows.netscan | grep '{ioc}'")
            print(f"  strings {args.file} | grep -B2 -A2 '{ioc}' | head -30")

    print("\n[✓] Done.")

if __name__ == "__main__":
    main()
