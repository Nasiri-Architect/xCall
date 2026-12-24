<!-- CHANGELOG.md -->
# Changelog

All notable changes to RelayServer follow [Semantic Versioning](https://semver.org/).

## [1.2.0] - 2026-12-19

- **Product:** RelayServer
- **New Version:** `1.2.0`
- **Previous Version:** `1.1.0`
- **Release Category:** MINOR (backward-compatible new features)

### New Features
- Added optional recipient-scoped sender profile metadata (`sender_name`, max 120 chars; `sender_bio`, max 200 chars) on `POST /contacts/request`, persisted via an idempotent SQLite migration (`ALTER TABLE contact_requests ADD COLUMN ...`) and returned in `GET /contacts/requests` and WebSocket `contact_request` events (`null` when absent).
- Upgraded `POST /register` to issue canonical 6-character codes (`XXXXXX`, display format `XXX-XXX`) from the unambiguous alphabet (`23456789ABCDEFGHJKMNPQRSTUVWXYZ`) while preserving full backward compatibility with legacy 5-character accounts across all REST routes, `/blobs` headers, and WebSocket handlers.
- Added `call:renegotiate` WebSocket frame (`callId`, server-stamped `from`, `sdpType: "offer" | "answer"`, `sdp`, `ts`) for pure in-memory mid-call SDP renegotiation between active call participants without storing or logging payloads.
- Added `call:ice_restart` WebSocket frame (`callId`, server-stamped `from`, `sdp`, optional `sdpType`, `ts`) for active-call recovery during network transitions (e.g. Wi-Fi to 4G/5G), also never stored or logged.
- Added per-user rate limiter (`CALL_SIGNAL_RATE_LIMIT_PER_MIN`, default `20/min`) covering combined `call:renegotiate` and `call:ice_restart` signaling frames.
- Added `MAX_SDP_BYTES` (default `131072` bytes / 128 KiB) and increased WebSocket read limit to `max(MAX_MESSAGE_BYTES, MAX_SDP_BYTES) + 64 KiB` (minimum 192 KiB) so ~64 KiB+ video call SDPs pass cleanly including JSON escaping.

### Bug Fixes
- Fixed HTTP 400 `invalid_json` on `POST /contacts/request` when clients include optional `sender_name` or `sender_bio` fields (including `null`).

### Improvements
- Increased `coturn` `max-bps` in `deploy/coturn/turnserver.conf` from `256000` (~2.0 Mbps) to `524288` bytes/sec (~4.2 Mbps per session) to meet the >=3 Mbps/user requirement for video calls over TURN relay, and documented `bps-capacity=0` and TCP/TLS relay fallback.
- Added automated tests covering `internal/auth` code generation/validation, idempotent v1.1.0 SQLite migration preserving 5-char accounts, UTF-8 rune truncation, `sender_name`/`sender_bio` REST + WebSocket delivery, 6-char/hyphenated/legacy 5-char E2E flows, invalid code 400 `invalid_code` rejections, and `TestActiveCallRenegotiateICERestartAndLargeVideoSDP` (70 KiB video SDPs, authorization, spoofed `from` overwrite, rate limiting).

### Architectural Changes
- Separated `store.BlockedEntry` from `store.ContactRequestEntry` so `GET /contacts/blocked` retains its clean `{code, created_at}` schema.
- Added `activeCallPeer` validation helper ensuring active-call frames only relay when `callId` exists, the call state is `"active"`, and the authenticated sender is one of the two participants.

### Compatibility Changes
- Fully backward compatible with `1.0.0` and `1.1.0` databases (legacy 5-char codes remain untouched), HTTP endpoints, and WebSocket APIs. All existing frames (`call_invite`, `call_ringing`, `call_accept`, `call_reject`, `call_busy`, `call_cancel`, `call_end`, `ice_candidate`, `call_missed`, `missed_call`, `event_ack`) remain unchanged.

### Known Limitations
- Go toolchain is not installed in the generation environment; verify final compilation and tests through GitHub Actions or a local Go 1.26.0 toolchain.
- In JSON, a single object cannot hold two distinct `"type"` keys, so `call:renegotiate` uses `"type": "call:renegotiate"` for the frame discriminator and `"sdpType": "offer" | "answer"` for the SDP role (`"sdp_type"` is accepted on input as well).

---

## [1.1.0] - 2026-12-18

- **Product:** RelayServer
- **New Version:** `1.1.0`
- **Previous Version:** `1.0.0`
- **Release Category:** MINOR (new features)

### New Features
- Set `Vazirmatn` as the default Persian/Latin font in both the embedded `/status` dashboard (4 offline WOFF2 subsets served from `GET /status/fonts/{file}` with zero CDN dependency) and the companion web preview (`@fontsource/vazirmatn`).
- Upgraded GitHub Actions workflow (`.github/workflows/release.yml`) to compile static Linux `amd64` and `arm64` binaries automatically on `push` to `main`, `v*.*.*` tags, and manual `workflow_dispatch`, publishing both standalone runnable binaries and `.tar.gz` bundles with `.sha256` checksums to GitHub Releases.

### Bug Fixes
- None.

### Improvements
- Added automatic `go mod tidy` and fallback Vazirmatn font fetching in GitHub Actions so CI builds cleanly even before `go.sum` or binary font files are committed manually.
- Hardened `/status/fonts/{file}` with an explicit filename allowlist and `font-src 'self'` CSP directive.

### Architectural Changes
- Embedded `internal/status/fonts/*.woff2` via `embed.FS` alongside `status.html`.

### Compatibility Changes
- Fully backward compatible with `1.0.0` HTTP and WebSocket APIs.

### Known Limitations
- Go toolchain is not installed in the generation environment; verify final compilation and tests through GitHub Actions or a local Go 1.23+ toolchain.

---

## [1.0.0] - 2026-12-18

- **Product:** RelayServer
- **New Version:** `1.0.0`
- **Previous Version:** None (initial release)
- **Release Category:** Initial Release (MAJOR `1.0.0`)

### New Features
- Single static Go binary (`CGO_ENABLED=0`) with pure-Go SQLite persistence (`modernc.org/sqlite`).
- User registration (`POST /register`) issuing unique unambiguous 5-char codes, SHA-256 hashed auth tokens, Ed25519/X25519 public keys, and per-IP rate limiting.
- Contact request, acceptance, rejection, listing, deletion, and bidirectional blocking with anti-enumeration responses.
- Authorized contact key lookup (`GET /users/{code}/keys`).
- Persistent WebSocket (`/ws`) supporting E2EE message queueing/ack-delete, presence updates, ping/pong keepalive, WebRTC call signaling, offline missed-call events, and 30-second ring timeout.
- Streaming encrypted blob upload (`POST /blobs`) and recipient-only download (`GET /blobs/{id}`) with auto-delete on complete transfer, storage quota cap, and 30-day TTL cleanup.
- Ephemeral HMAC-SHA1 TURN REST API credentials (`GET /turn-credentials`).
- Public `GET /health` endpoint and Basic-Auth-protected embedded Persian RTL `GET /status` page polling `GET /status.json` every 5 seconds with aggregate-only metrics.
- Hardened Ubuntu deployment configs: `coturn`, `Caddyfile`, `nginx.conf`, self-signed TLS pinning generator, `systemd` unit, `install.sh`, and GitHub Actions release workflow.
- Automated Go unit/integration tests and standalone two-client call smoke test (`scripts/test_call.go`).
- Full English HTTP/WebSocket API specification (`docs/API.md`) and bilingual `README.md`.

### Bug Fixes
- Not applicable (initial release).

### Improvements
- SQLite tuned with WAL mode, single writer connection, and 8 MB page cache for 512 MB RAM servers.
- WebSocket writes isolated to a dedicated `writePump` goroutine with bounded buffers.
- Self-hosted `/status` dashboard with zero CDN dependencies and `textContent`-only DOM updates.

### Architectural Changes
- Initial modular architecture across `cmd/server`, `internal/config`, `internal/auth`, `internal/ratelimit`, `internal/store`, `internal/status`, and `internal/server`.

### Compatibility Changes
- Initial public API contract defined in `docs/API.md`.

### Known Limitations
- Go toolchain was not available in the generation environment; run `go mod tidy` and `go test ./...` before production deployment.
- Single-IP servers require SNI multiplexing (documented in `deploy/nginx.conf`) or separate ports to serve both HTTPS/WSS and TURNS on TCP/443.
