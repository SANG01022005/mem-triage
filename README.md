# mem_triage — Memory Forensics Fast Triage Pipeline

## Giải quyết bài toán: "Đọc memory nhanh hơn"

Thay vì chạy từng plugin Volatility và đọc từng dòng output, pipeline này:

1. **Extract** toàn bộ IP/Domain ra một lần
2. **Bulk check** với Threat Intelligence (VirusTotal)

---

## FILE

| File | Mục đích |
|------|----------|
| `mem_triage.py` | Pipeline đầy đủ: extract → TI check → HTML report |

---

## CÁCH DÙNG
```bash
python3 mem_triage.py -f pid.1220.dmp --vol-file hihihaha.dmp --vt-key <API-KEY> --top 200 --output-dir ./results
```
