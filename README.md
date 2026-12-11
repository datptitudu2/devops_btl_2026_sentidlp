# SentinelDLP — Distributed AI-Powered DLP Gateway

Dự án BTL gộp 2 môn **Thực hành DevOps (DevSecOps)** và **Các Hệ Thống Phân Tán**.
Xem bản đề xuất đề tài, kiến trúc chi tiết và bảng phân công nhóm tại [docs/DE-XUAT-DE-TAI.md](docs/DE-XUAT-DE-TAI.md).

---

## 1. An toàn khi chạy trên Server GPU dùng chung (2x RTX 5090)

Mọi cấu hình trong repo đều tuân thủ nghiêm ngặt quy tắc **không ảnh hưởng đến người dùng khác đang SSH cùng server**:
- **Tách biệt hoàn toàn bằng `COMPOSE_PROJECT_NAME=dlp_btl_2026`** (và `dlp_btl_2026_ai` cho Ollama) → tuyệt đối không đụng container/network/volume của người khác.
- **Không dùng port mặc định nhạy cảm** (`80/443/3000/5432/6379/11434`): mặc định map sang `18080` (Web/API), `13000` (Grafana), `19090` (Prometheus), `19001` (MinIO Console), `11435` (Ollama — bind `127.0.0.1`).
- **Giới hạn cứng GPU & RAM:** `deploy/host-ai-shared.yml` ghim đúng 1 GPU (`GPU_INDEX=1`, kiểm tra card rảnh bằng `nvidia-smi`), bật `OLLAMA_KEEP_ALIVE=10m` để tự giải phóng VRAM sau 10 phút không dùng.
- **Ansible Hardening có chốt an toàn (`is_dedicated_vm=true`):** Chỉ chạy trong 3 VM riêng của bạn, tự động từ chối chạy trên Host chung.

---

## 2. Khởi chạy nhanh (Chạy thử Local hoặc trên Server)

### Bước 1: Tạo file `.env`
```bash
cp .env.example .env
# Chỉnh sửa GPU_INDEX (0 hoặc 1 từ nvidia-smi), mật khẩu và TELEGRAM_BOT_TOKEN nếu cần
```

### Bước 2: Chạy Ollama AI Inference (trên Host có GPU)
```bash
docker compose -f deploy/host-ai-shared.yml up -d
docker exec dlp_btl_ollama ollama pull qwen2.5:3b
docker exec dlp_btl_ollama ollama pull nomic-embed-text
```

### Bước 3: Chạy cụm Distributed DLP + Monitoring
```bash
docker compose -f deploy/docker-compose.local.yml up -d --build
```

Truy cập các giao diện:
- **SentinelDLP Web Admin & Playground:** `http://127.0.0.1:18080`
  - Tài khoản mặc định: `admin / Admin@DLP2026!` | `analyst / Analyst@DLP2026!` | `employee / Employee@DLP2026!`
- **Grafana Dashboard:** `http://127.0.0.1:13000` (`admin / GrafanaStrongPass2026!`)
- **Prometheus:** `http://127.0.0.1:19090`
- **MinIO Console (Quarantine & Backups):** `http://127.0.0.1:19001`

---

## 3. Chạy kiểm thử Demo cho 2 môn

### A. Kiểm thử Bảo mật & Chống Bypass Guardrail (Môn DevOps)
```bash
python scripts/redteam_test.py --base-url http://127.0.0.1:18080
```
Kiểm chứng 11 kịch bản: Edge WAF SQLi/Scanner, AWS Key, Base64 secret, Zero-Width + Cyrillic Homoglyph + Prompt Injection, Leetspeak injection, Delimiter Escape, Markdown Exfiltration, CCCD PII, RBAC/IDOR, và RAG Ingestion Sanitizer.

### B. Kiểm thử Hệ thống Phân tán (Môn Các Hệ Thống Phân Tán)
```bash
python scripts/distributed_test.py --base-url http://127.0.0.1:18080 --requests 30
```
Demo Failover trực tiếp:
```bash
# Tắt đột ngột Gateway #2 giữa lúc đang chạy -> chạy lại distributed_test.py vẫn 0% lỗi!
docker stop dlp_gw_2
python scripts/distributed_test.py --base-url http://127.0.0.1:18080
docker start dlp_gw_2
```

### C. Kiểm thử Backup & Disaster Recovery (Đo RTO)
```bash
export BACKUP_ENCRYPTION_PASSPHRASE="replace-with-strong-aes256-backup-passphrase!"
bash infra/backup/backup_pg_to_minio.sh
bash infra/backup/restore_pg_from_minio.sh dlp_pg_<TIMESTAMP>.sql.gz.enc
```
