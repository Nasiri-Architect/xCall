<!-- README.md -->
# RelayServer — Private E2EE Messenger & Voice Call Relay

**Version:** `1.2.0` | **License:** Apache-2.0 (see [LICENSE](LICENSE))

---

## English Documentation

### Purpose & Objectives
RelayServer is a lightweight, single-binary Go backend for a small private messenger and WebRTC voice-call app (family and friends, a few dozen users). It is designed for low-resource Ubuntu VPS servers (~512 MB RAM) without Firebase Cloud Messaging (FCM). Clients maintain a persistent WebSocket connection and perform all end-to-end encryption (E2EE) locally; the server only relays and temporarily stores opaque encrypted payloads.

### Feature Status
- **Implemented:**
  - Single static Go binary (`CGO_ENABLED=0`) with pure-Go SQLite (`modernc.org/sqlite`, WAL mode, low-memory pragmas).
  - User registration (`POST /register`) with random unambiguous 6-char canonical code (`XXXXXX`, display format `XXX-XXX`, excluding `O, 0, I, 1, L`; full backward compatibility with legacy 5-char codes), SHA-256 hashed auth token, Ed25519/X25519 public key storage, and per-IP rate limiting.
  - Contact request (with optional recipient-scoped `sender_name` / `sender_bio`), acceptance, rejection, listing, deletion, and bidirectional blocking with uniform anti-enumeration responses.
  - Authorized public key lookup (`GET /users/{code}/keys`).
  - Persistent WebSocket (`/ws`) with Bearer token auth, presence snapshots/updates, protocol & JSON ping/pong, encrypted message queue with deduplication and ack-to-delete, and WebRTC voice/video call signaling (`call_invite`, `call_ringing`, `call_accept`, `call_reject`, `call_busy`, `call_cancel`, `call_end`, `ice_candidate`, plus v1.2.0 active-call `call:renegotiate` and `call:ice_restart` with rate limiting and 128 KiB SDP limit).
  - Offline and 30-second unanswered call handling emitting `call_missed` to the caller and persisting `missed_call` for the callee.
  - Streaming encrypted blob upload (`POST /blobs`) and recipient-only download (`GET /blobs/{id}`) with auto-delete on complete transfer, total disk quota, and 30-day TTL cleanup.
  - Ephemeral coturn TURN REST API credentials (`GET /turn-credentials`, HMAC-SHA1).
  - Public `GET /health` and Basic-Auth-protected embedded Persian RTL `GET /status` + `GET /status.json` monitoring dashboard using offline embedded `Vazirmatn` WOFF2 fonts (`GET /status/fonts/{file}`, no external CDN, aggregate metrics only).
  - Deployment configs: `coturn`, `Caddyfile`, `nginx.conf`, self-signed certificate pinning helper, hardened `systemd` unit, Ubuntu install script, and automated GitHub Actions build & release workflow (publishes ready-to-run Linux `amd64`/`arm64` binaries and `.tar.gz` bundles to GitHub Releases).
  - Automated unit/integration tests and a standalone two-client call smoke test (`scripts/test_call.go`).
- **In Progress:** None.
- **Planned:** Optional key rotation endpoint and configurable per-user blob quotas.

### Technology Stack & Architecture
- **Language:** Go 1.23+ (single static binary)
- **Database:** SQLite via `modernc.org/sqlite` (zero cgo)
- **WebSocket:** `github.com/gorilla/websocket`
- **Voice Relay:** `coturn` (UDP/TCP 3478 + TURNS TLS 443)
- **TLS Reverse Proxy:** Caddy or nginx
- **Embedded UI Font:** `Vazirmatn` (WOFF2 subsets embedded inside the binary)

### Supported Platforms & Requirements
- **Server:** Ubuntu 22.04 / 24.04 LTS (`amd64` or `arm64`), 512 MB RAM minimum, 5 GB disk recommended.
- **Build Machine / CI:** Go 1.23+ (or download precompiled binaries from GitHub Releases).

### Project Structure
```text
relayserver/
├── .github/workflows/release.yml
├── cmd/server/main.go
├── deploy/
│   ├── coturn/turnserver.conf
│   ├── Caddyfile
│   ├── gen-self-signed.sh
│   ├── install.sh
│   ├── nginx.conf
│   ├── relayserver.env.example
│   └── relayserver.service
├── docs/API.md
├── internal/
│   ├── auth/auth.go
│   ├── config/config.go
│   ├── ratelimit/limiter.go
│   ├── server/{blobs,contacts,http,server,server_test,status,sysinfo_linux,sysinfo_other,turn,ws}.go
│   ├── status/
│   │   ├── embed.go
│   │   ├── status.html
│   │   └── fonts/vazirmatn-{arabic,latin}-{400,700}-normal.woff2
│   └── store/{store.go,store_test.go}
├── scripts/test_call.go
├── CHANGELOG.md
├── go.mod
├── LICENSE
└── README.md
```

### Build, Test & Run
```bash
# Resolve checksums (first time)
go mod tidy

# Run vet and automated tests
go vet ./...
CGO_ENABLED=0 go test -v ./...

# Build static Linux amd64 binary
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o bin/relayserver ./cmd/server

# Smoke test against a running server
go run ./scripts/test_call.go -url http://127.0.0.1:8080
```

### Ubuntu Installation Overview
1. Build or download the Linux binary into `bin/relayserver`.
2. Run `sudo bash deploy/install.sh` (creates `relayserver` system user, `/var/lib/relayserver`, `/etc/relayserver/relayserver.env` with random secrets, and enables the systemd unit).
3. Install and configure `coturn` using `deploy/coturn/turnserver.conf` with the exact `TURN_SECRET` from `/etc/relayserver/relayserver.env`.
4. Configure Caddy (`deploy/Caddyfile`) or nginx (`deploy/nginx.conf`) for TLS (Let's Encrypt, or self-signed cert from `deploy/gen-self-signed.sh` + Android pinning).
5. Open required firewall ports (`ufw`).

### Known Limitations
- Because Android clients do not use FCM, background OS restrictions may close the persistent WebSocket unless the user grants battery optimization exemption or runs a foreground service.
- On a single-IP server, both HTTPS/WSS and TURNS cannot bind TCP/443 simultaneously without SNI multiplexing (example provided in `deploy/nginx.conf`) or using a separate port/subdomain IP.

### Licensing
Recommended default: **Apache License 2.0** (see `LICENSE`). All Go dependencies (`gorilla/websocket` BSD-2-Clause, `modernc.org/sqlite` BSD-3-Clause) are permissive and compatible. Professional legal review is advised for commercial distribution.

---

## مستندات فارسی

### هدف و کاربرد پروژه
`RelayServer` یک سرور سبک و تک‌باینری با زبان Go برای پیام‌رسان و تماس صوتی خصوصی (مناسب خانواده و دوستان، در حد چند ده کاربر) است. این سرور برای اجرا روی سرور لینوکس Ubuntu با منابع محدود (حدود ۵۱۲ مگابایت رم) و بدون وابستگی به FCM طراحی شده است. تمام رمزنگاری‌ها روی کلاینت انجام می‌شود (E2EE) و سرور فقط بسته‌های رمزشده و فایل‌ها را به‌صورت موقت نگه‌داری و منتقل می‌کند.

### وضعیت قابلیت‌ها
- **پیاده‌سازی‌شده:**
  - تک‌باینری ایستا بدون cgo با پایگاه‌داده SQLite (`modernc.org/sqlite` در حالت WAL با مصرف رم پایین).
  - ثبت‌نام کاربر (`POST /register`) با کد ۶ حرفی تصادفی (`XXXXXX` / نمایش `XXX-XXX` بدون حروف مبهم `O, 0, I, 1, L` و سازگاری کامل با کدهای ۵ حرفی قدیمی)، ذخیره فقط هش SHA-256 توکن، ذخیره کلیدهای عمومی Ed25519 و X25519، و محدودیت نرخ بر اساس IP.
  - مدیریت کامل مخاطبین (ارسال درخواست با `sender_name` و `sender_bio` اختیاری، تأیید، رد، لیست، حذف، بلاک/آنبلاک) با پاسخ یکنواخت برای جلوگیری از حدس کد.
  - دریافت کلیدهای عمومی فقط برای مخاطبان تأییدشده (`GET /users/{code}/keys`).
  - کانال دائمی WebSocket (`/ws`) شامل صف پیام رمزشده با ack و حذف، حضور آنلاین/آفلاین، ping/pong، سیگنالینگ کامل تماس WebRTC صوتی/تصویری (تا ۱۲۸ کیلوبایت SDP)، و فریم‌های جدید `call:renegotiate` و `call:ice_restart` ویژه تماس‌های فعال با rate-limit اختصاصی و بدون ذخیره/لاگ SDP.
  - تشخیص آفلاین بودن گیرنده یا عدم پاسخ در ۳۰ ثانیه: اعلام `call_missed` به تماس‌گیرنده و ذخیره رویداد `missed_call` برای گیرنده.
  - آپلود جریانی فایل/صدا (`POST /blobs`)، دانلود فقط توسط گیرنده مجاز (`GET /blobs/{id}`)، حذف خودکار پس از دریافت کامل، و پاک‌سازی دوره‌ای پس از ۳۰ روز.
  - صدور اعتبارنامه موقت TURN REST API (`GET /turn-credentials`).
  - `GET /health` عمومی و صفحه فارسی/RTL مانیتورینگ `GET /status` با فونت پیش‌فرض **Vazirmatn** (embed شده به‌صورت آفلاین در باینری از مسیر `GET /status/fonts/{file}`، بدون CDN) همراه با `GET /status.json` پشت Basic Auth و بدون نمایش کد/نام/محتوای پیام.
  - فایل‌های استقرار کامل (coturn، Caddy، nginx، تولید گواهی self-signed با SPKI pin، systemd محدودشده، اسکریپت نصب و اکشن خودکار GitHub Actions که باینری‌های آماده اجرا را در بخش Releases منتشر می‌کند).
  - تست‌های خودکار واحد و یکپارچه + اسکریپت تست تماس بین دو کلاینت.
- **در حال انجام:** ندارد.
- **برنامه‌ریزی‌شده:** قابلیت چرخش کلید (key rotation) و سهمیه حجم فایل برای هر کاربر.

### دریافت باینری آماده از GitHub Releases (بدون نیاز به نصب Go)
هر بار که تغییرات به شاخه `main` push شوند، یک تگ `v*.*.*` ساخته شود یا اکشن `Build and Release` به‌صورت دستی اجرا شود، GitHub Actions به‌صورت خودکار کد را کامپایل کرده و فایل‌های آماده اجرا را در بخش **Releases** قرار می‌دهد:
- `RelayServer-1.2.0-Linux-amd64` (باینری مستقیم برای اکثر سرورهای Ubuntu)
- `RelayServer-1.2.0-Linux-amd64.tar.gz` (بسته کامل شامل فایل‌های استقرار و مستندات)
- فایل `.sha256` برای راستی‌آزمایی سلامت فایل

```bash
# دانلود مستقیم و اجرا روی سرور Ubuntu
chmod +x RelayServer-1.2.0-Linux-amd64
mkdir -p bin && mv RelayServer-1.2.0-Linux-amd64 bin/relayserver
sudo bash deploy/install.sh
```

### راهنمای گام‌به‌گام نصب روی Ubuntu خالی

```bash
# ۱) به‌روزرسانی سیستم و نصب ابزارهای پایه
sudo apt update && sudo apt install -y curl ufw openssl coturn

# ۲) دریافت یا ساخت باینری لینوکس (روی سیستم توسعه یا سرور با Go 1.23+)
go mod tidy
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o bin/relayserver ./cmd/server

# ۳) نصب سرور و ساخت فایل env با رمزهای تصادفی
sudo bash deploy/install.sh

# ۴) تنظیم coturn
sudo cp deploy/coturn/turnserver.conf /etc/turnserver.conf
# مقدار TURN_SECRET از /etc/relayserver/relayserver.env را در static-auth-secret قرار دهید
# مقدار external-ip و realm را با IP/دامنه سرور جایگزین کنید
sudo sed -i 's/#TURNSERVER_ENABLED=1/TURNSERVER_ENABLED=1/' /etc/default/coturn || true
sudo systemctl enable --now coturn

# ۵) تنظیم TLS
# حالت با دامنه (Let's Encrypt با Caddy):
sudo apt install -y caddy
sudo cp deploy/Caddyfile /etc/caddy/Caddyfile
# api.example.com را با دامنه واقعی جایگزین کنید و:
sudo systemctl reload caddy

# حالت بدون دامنه (گواهی self-signed + pinning در اندروید):
# sudo bash deploy/gen-self-signed.sh YOUR_PUBLIC_IP
# خروجی sha256/... را در OkHttp CertificatePinner اپلیکیشن اندروید قرار دهید.

# ۶) باز کردن پورت‌های فایروال
sudo ufw allow 22/tcp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 3478/tcp
sudo ufw allow 3478/udp
sudo ufw allow 49152:49500/udp
sudo ufw enable

# ۷) بررسی سلامت و لاگ‌ها
curl -s http://127.0.0.1:8080/health
sudo journalctl -u relayserver -f
```

### محدودیت‌های شناخته‌شده
- به‌دلیل نبود FCM، اندروید ممکن است در پس‌زمینه اتصال WebSocket را ببندد؛ لازم است اپ از سرویس Foreground یا استثنای بهینه‌سازی باتری استفاده کند.
- روی سرور دارای یک IP عمومی، اشتراک پورت TCP/443 بین HTTPS و TURNS نیازمند مالتی‌پلکسینگ SNI (موجود در `deploy/nginx.conf`) یا استفاده از پورت جداگانه است.
- این کد در محیط بدون Go تهیه شده و قبل از استقرار باید با `go mod tidy` و `go test ./...` روی ماشین دارای Go 1.23+ تأیید شود.

### مجوز
مجوز پیشنهادی **Apache License 2.0** است (`LICENSE`). وابستگی‌های پروژه مجوزهای سازگار BSD دارند. در صورت استفاده تجاری یا اختصاصی، بررسی نهایی حقوقی توصیه می‌شود.
