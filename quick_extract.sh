#!/usr/bin/env bash
# ============================================================
# quick_extract.sh — Trích xuất IP/Domain siêu nhanh từ dump
# Dùng khi chưa có API key hoặc muốn xem nhanh trước khi check TI
#
# Cách dùng:
#   chmod +x quick_extract.sh
#   ./quick_extract.sh hihihaha.dmp
#   ./quick_extract.sh hihihaha.dmp | sort | uniq -c | sort -rn
# ============================================================

DUMP="$1"

if [[ -z "$DUMP" ]]; then
  echo "Usage: $0 <dump_file>"
  exit 1
fi

echo "========================================"
echo "  QUICK EXTRACT — IP & DOMAIN"
echo "  File: $DUMP"
echo "========================================"

# ── Tạo thư mục output ──
OUTDIR="triage_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUTDIR"

echo ""
echo "[1/4] Chạy Volatility netstat/netscan..."
vol -f "$DUMP" windows.netstat  2>/dev/null > "$OUTDIR/vol_netstat.txt"  || true
vol -f "$DUMP" windows.netscan  2>/dev/null > "$OUTDIR/vol_netscan.txt"  || true
vol -f "$DUMP" windows.cmdline  2>/dev/null > "$OUTDIR/vol_cmdline.txt"  || true

echo "[2/4] Extract strings từ toàn bộ dump..."
strings -a -n 6 "$DUMP" > "$OUTDIR/strings_all.txt" 2>/dev/null

echo "[3/4] Filter IP addresses (public only)..."
grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' "$OUTDIR/strings_all.txt" \
    "$OUTDIR/vol_netstat.txt" "$OUTDIR/vol_netscan.txt" 2>/dev/null \
  | grep -vE '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.|169\.254\.|0\.|255\.)' \
  | sort -t. -k1,1n -k2,2n -k3,3n -k4,4n \
  | uniq -c \
  | sort -rn \
  > "$OUTDIR/ips_ranked.txt"

# Danh sách IP unique không có count (để import vào tools)
awk '{print $2}' "$OUTDIR/ips_ranked.txt" > "$OUTDIR/ips_unique.txt"

echo "[4/4] Filter domains..."
grep -oiE '\b([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+\
(com|net|org|info|biz|tv|io|co|xyz|ru|cn|uk|de|fr|br|gov|edu|mil)\b' \
    "$OUTDIR/strings_all.txt" 2>/dev/null \
  | tr '[:upper:]' '[:lower:]' \
  | grep -vE '(microsoft\.com|windowsupdate\.com|google\.com|bing\.com|apple\.com)' \
  | sort | uniq -c | sort -rn \
  > "$OUTDIR/domains_ranked.txt"

awk '{print $2}' "$OUTDIR/domains_ranked.txt" > "$OUTDIR/domains_unique.txt"

echo ""
echo "========================================"
echo "  KẾT QUẢ"
echo "========================================"
echo "  Public IPs found   : $(wc -l < "$OUTDIR/ips_unique.txt")"
echo "  Domains found      : $(wc -l < "$OUTDIR/domains_unique.txt")"
echo ""
echo "  Output directory   : $OUTDIR/"
echo "  ├── ips_unique.txt       ← import vào VirusTotal/AbuseIPDB"
echo "  ├── ips_ranked.txt       ← IP xuất hiện nhiều nhất (suspicion score)"
echo "  ├── domains_unique.txt   ← import vào VirusTotal"
echo "  ├── domains_ranked.txt   ← domain xuất hiện nhiều nhất"
echo "  ├── vol_netstat.txt      ← kết nối đang active"
echo "  └── strings_all.txt      ← toàn bộ strings raw"
echo ""
echo "  TOP 10 IPs (theo tần suất xuất hiện):"
head -10 "$OUTDIR/ips_ranked.txt" | awk '{printf "    %5d lần — %s\n", $1, $2}'
echo ""
echo "  TOP 10 Domains:"
head -10 "$OUTDIR/domains_ranked.txt" | awk '{printf "    %5d lần — %s\n", $1, $2}'
echo ""

# Tạo file one-liner để paste vào VirusTotal Intelligence
echo ""
echo "[*] One-liner để check bulk trên VirusTotal (cần VT Enterprise):"
echo "    cat $OUTDIR/ips_unique.txt | while read ip; do curl -s \\"
echo "      -H 'x-apikey: YOUR_KEY' \\"
echo "      \"https://www.virustotal.com/api/v3/ip_addresses/\$ip\" \\"
echo "      | jq -r '.data.attributes.last_analysis_stats'; done"
echo ""
echo "[✓] Xong! Dùng ips_unique.txt và domains_unique.txt để bulk check TI."
