# mem_triage — Memory Forensics Fast Triage Pipeline

## Giải quyết bài toán của leader: "Đọc memory nhanh hơn"

Thay vì chạy từng plugin Volatility và đọc từng dòng output, pipeline này:

1. **Extract** toàn bộ IP/Domain ra một lần
2. **Bulk check** với Threat Intelligence (VirusTotal, AbuseIPDB)
3. **Map ngược** lại: IOC nào độc hại → nó nằm ở đâu trong memory?

---

## CÁC FILE

| File | Mục đích |
|------|----------|
| `mem_triage.py` | Pipeline đầy đủ: extract → TI check → HTML report |
| `quick_extract.sh` | Bash script siêu nhanh, không cần API key |

---

## CÁCH DÙNG

### Option A — Siêu nhanh (không cần API key, xem ngay trong 1-2 phút)

```bash
chmod +x quick_extract.sh
./quick_extract.sh hihihaha.dmp
```

Output:
- `triage_YYYYMMDD/ips_unique.txt` — danh sách IP để paste vào VirusTotal
- `triage_YYYYMMDD/domains_unique.txt` — danh sách domain
- `triage_YYYYMMDD/ips_ranked.txt` — IP nào xuất hiện nhiều nhất (dấu hiệu nghi ngờ)

---

### Option B — Pipeline đầy đủ (cần VT API key, tự động check TI)

```bash
# Cài dependencies (chỉ cần lần đầu)
pip3 install requests  # optional, script dùng urllib built-in

# Chế độ fast (dùng strings scan — nhanh, vài phút)
python3 mem_triage.py -f hihihaha.dmp --vt-key YOUR_VT_API_KEY

# Chế độ full (dùng tất cả Volatility plugins — chính xác hơn, ~20 phút)
python3 mem_triage.py -f hihihaha.dmp --vt-key YOUR_VT_API_KEY --mode full

# Thêm AbuseIPDB để check IP chính xác hơn
python3 mem_triage.py -f hihihaha.dmp \
  --vt-key YOUR_VT_API_KEY \
  --abuseipdb-key YOUR_ABUSE_KEY \
  --output-dir ./results
```

Output:
- `*_iocs_raw.json` — tất cả IOC đã extract
- `*_ti_results.json` — kết quả TI (import vào SIEM)
- `*_report.html` — **dashboard đẹp để share/present**

---

## LẤY API KEY Ở ĐÂU?

| Service | Link | Free tier |
|---------|------|-----------|
| VirusTotal | https://www.virustotal.com/gui/join-us | 4 req/phút, 500 req/ngày |
| AbuseIPDB | https://www.abuseipdb.com/register | 1000 req/ngày |
| AlienVault OTX | https://otx.alienvault.com | Không giới hạn |

---

## TẠI SAO CÁCH NÀY NHANH HƠN?

### Cách cũ (Manual):
```
vol netstat → đọc từng dòng IP
vol pstree  → tìm process nghi ngờ
vol netscan → đối chiếu
→ Paste từng IP vào VirusTotal thủ công
→ Tổng thời gian: 30-60 phút
```

### Cách mới (Pipeline):
```
./quick_extract.sh dump.dmp     ← 2 phút, extract tất cả
python3 mem_triage.py ...       ← tự động check TI, tạo report
→ Kết quả: dashboard với highlight đỏ/vàng/xanh
→ Tổng thời gian: 5-10 phút (không tính API wait)
```

---

## FLOW ĐẦY ĐỦ

```
Memory Dump (.dmp)
       │
       ├─► strings -a dump.dmp          ← Extract raw strings (nhanh nhất)
       ├─► vol windows.netstat          ← Active connections
       ├─► vol windows.netscan          ← All connections
       └─► vol windows.cmdline          ← Command lines (có thể có domain/IP)
                │
                ▼
         Regex Extract
         ┌──────────────┐
         │  IPs (public)│
         │  Domains     │
         └──────────────┘
                │
                ▼
        TI Bulk Check
        ┌─────────────────────┐
        │ VirusTotal API      │  → malicious/suspicious/clean
        │ AbuseIPDB API       │  → abuse score
        │ (AlienVault OTX)    │  → threat intel
        └─────────────────────┘
                │
                ▼
         HTML Report / JSON
         → Highlight đỏ = MALICIOUS
         → Map ngược: IOC này thấy ở plugin nào, process nào
```

---

## BỔ SUNG: CHECK NHANH 1 IP/DOMAIN

```bash
# Check nhanh 1 IP bằng curl
VT_KEY="your_api_key"
IP="106.187.94.116"

curl -s -H "x-apikey: $VT_KEY" \
  "https://www.virustotal.com/api/v3/ip_addresses/$IP" \
  | python3 -c "
import sys, json
d = json.load(sys.stdin)
stats = d['data']['attributes']['last_analysis_stats']
print(f\"Malicious: {stats['malicious']}/{sum(stats.values())}\")
"

# Check 1 domain
DOMAIN="yourcsecret.co.tv"
curl -s -H "x-apikey: $VT_KEY" \
  "https://www.virustotal.com/api/v3/domains/$DOMAIN" \
  | python3 -c "
import sys, json
d = json.load(sys.stdin)
stats = d['data']['attributes']['last_analysis_stats']
print(f\"Malicious: {stats['malicious']}/{sum(stats.values())}\")
"
```

---

## TÍCH HỢP VỚI ALIENVAULT OTX (miễn phí, không giới hạn)

```python
# Thêm vào mem_triage.py nếu muốn dùng OTX thay VT
import urllib.request, json

def otx_check_ip(ip, otx_key):
    url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
    req = urllib.request.Request(url, headers={"X-OTX-API-KEY": otx_key})
    with urllib.request.urlopen(req) as r:
        data = json.loads(r.read())
    pulse_count = data.get("pulse_info", {}).get("count", 0)
    return {
        "pulse_count": pulse_count,
        "verdict": "MALICIOUS" if pulse_count > 5
                   else "SUSPICIOUS" if pulse_count > 0
                   else "CLEAN"
    }
```
