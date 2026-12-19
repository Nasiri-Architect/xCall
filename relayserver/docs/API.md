<!-- docs/API.md -->
# RelayServer API Reference (v1.1.0)

This document specifies every HTTP endpoint and WebSocket message frame exposed by RelayServer for the Android client.

## Conventions

- **Base URL**: `https://<host>` (REST) and `wss://<host>/ws` (WebSocket).
- **Authentication**: Pass the bearer token received from `POST /register`:
  ```http
  Authorization: Bearer <auth_token>
  ```
- **User Code Format**: 5 uppercase characters from the unambiguous alphabet:
  `23456789ABCDEFGHJKMNPQRSTUVWXYZ` (excludes `O`, `0`, `I`, `1`, `L`).
- **Timestamps**: Unix epoch milliseconds (`int64`).
- **Zero-Knowledge Relay**: The server never inspects, decrypts, or logs message ciphertexts, SDP payloads, or blob contents. Clients perform all E2EE (X25519 key agreement + Ed25519 signatures + AEAD).
- **Error Format**: All HTTP errors return JSON:
  ```json
  { "error": "error_code" }
  ```

---

## HTTP Endpoints

### 1. Register Identity — `POST /register`

Unauthenticated. Rate-limited per IP (`REGISTER_RATE_LIMIT_PER_HOUR`, default `5/hour`).

**Request**
```json
{
  "ed25519_public_key": "<base64-encoded 32-byte Ed25519 public key>",
  "x25519_public_key": "<base64-encoded 32-byte X25519 public key>"
}
```

**Response — `201 Created`**
```json
{
  "code": "K7M2P",
  "auth_token": "8uF3...43-char-base64url-token...",
  "ed25519_public_key": "<canonical base64>",
  "x25519_public_key": "<canonical base64>",
  "created_at": 1766100000000
}
```

Store `auth_token` in Android Keystore / EncryptedSharedPreferences. The server stores only its SHA-256 hash.

**Errors**: `400 invalid_json | invalid_ed25519_public_key | invalid_x25519_public_key`, `429 rate_limit_exceeded` (includes `Retry-After` header).

---

### 2. Fetch Public Keys — `GET /users/{code}/keys`

Authenticated. Allowed only for your own code or an **accepted, non-blocked** contact.

**Response — `200 OK`**
```json
{
  "code": "R9T4W",
  "ed25519_public_key": "<base64>",
  "x25519_public_key": "<base64>",
  "created_at": 1766100005000
}
```

**Errors**: `400 invalid_code`, `401`, `403 not_an_accepted_contact`, `404 not_found`.

---

### 3. Contacts Management

#### Send Contact Request — `POST /contacts/request`
Authenticated. Rate-limited per user (`CONTACT_REQ_RATE_LIMIT_PER_HOUR`, default `10/hour`).
Returns a uniform `202 Accepted` response even if the target code does not exist or has blocked you, preventing code enumeration.

**Request**
```json
{ "code": "R9T4W" }
```

**Response — `202 Accepted`** (or `200 OK` if already accepted)
```json
{ "status": "submitted" }
```
```json
{ "status": "already_contacts" }
```

#### List Accepted Contacts — `GET /contacts`
**Response — `200 OK`**
```json
{
  "contacts": [
    {
      "code": "R9T4W",
      "online": true,
      "last_seen": 1766100123000,
      "accepted_at": 1766100010000
    }
  ]
}
```

#### List Pending Requests — `GET /contacts/requests`
**Response — `200 OK`**
```json
{
  "incoming": [
    { "code": "N5H8Q", "created_at": 1766100200000 }
  ],
  "outgoing": [
    { "code": "P3V6X", "created_at": 1766100210000 }
  ]
}
```

#### Accept Request — `POST /contacts/accept`
**Request**: `{ "code": "N5H8Q" }`
**Response — `200 OK`**: `{ "status": "accepted" }`
Also triggers WebSocket `contact_accepted` to requester and `presence` to acceptor.

#### Reject / Cancel Pending Request — `POST /contacts/reject`
**Request**: `{ "code": "N5H8Q" }`
**Response — `200 OK`**: `{ "status": "rejected" }`

#### Delete Contact — `DELETE /contacts/{code}`
**Response — `200 OK`**: `{ "status": "deleted" }`

#### Block User — `POST /contacts/block`
Removes any existing contact and pending request between both users.
**Request**: `{ "code": "N5H8Q" }`
**Response — `200 OK`**: `{ "status": "blocked" }`

#### Unblock User — `DELETE /contacts/block/{code}`
**Response — `200 OK`**: `{ "status": "unblocked" }`

#### List Blocked Users — `GET /contacts/blocked`
**Response — `200 OK`**:
```json
{
  "blocked": [
    { "code": "N5H8Q", "created_at": 1766100300000 }
  ]
}
```

---

### 4. Encrypted Blobs (Files & Voice Notes)

#### Upload Blob — `POST /blobs`
Authenticated. Raw binary request body (do **not** use multipart/form-data). Client encrypts the file/voice note before uploading.

**Headers**
- `Authorization: Bearer <auth_token>`
- `Content-Type: application/octet-stream`
- `X-Recipient: <5-char accepted contact code>`
- `X-Blob-Kind: file` or `voice` (optional, defaults to `file`)

**Response — `201 Created`**
```json
{
  "blob_id": "3f2504e0-4f89-41d3-9a0c-0305e82c3301",
  "kind": "voice",
  "size_bytes": 18432,
  "expires_at": 1768692000000
}
```

After upload, send a WebSocket `message_send` with `"kind": "voice"` (or `"file"`), `"blob_id"`, and an encrypted `"ciphertext"` envelope containing the blob decryption key, nonce, MIME type, filename, and duration.

**Errors**: `400 invalid_recipient | invalid_blob_kind | empty_blob | upload_failed`, `403 not_an_accepted_contact`, `413 blob_too_large`, `507 storage_quota_exceeded`.

#### Download Blob — `GET /blobs/{id}`
Authenticated. Allowed **only** for the intended `recipient_code`.

**Response — `200 OK`**
- Raw encrypted binary stream (`application/octet-stream`)
- Headers: `Content-Length`, `X-Blob-Kind`, `X-Blob-Sender`
- Automatically deleted from disk and database once the full response finishes streaming.
- Unclaimed blobs expire automatically after `BLOB_TTL_DAYS` (default 30 days).

**Errors**: `400 invalid_blob_id`, `403 forbidden`, `404 not_found | blob_expired`.

---

### 5. TURN Credentials — `GET /turn-credentials`

Authenticated. Generates ephemeral coturn TURN REST API credentials (`HMAC-SHA1`).

**Response — `200 OK`**
```json
{
  "username": "1766103600:a1b2c3d4e5f60718",
  "password": "<base64 HMAC-SHA1>",
  "ttl": 3600,
  "expires_at": 1766103600000,
  "urls": [
    "stun:turn.example.com:3478",
    "turn:turn.example.com:3478?transport=udp",
    "turn:turn.example.com:3478?transport=tcp",
    "turns:turn.example.com:443?transport=tcp"
  ]
}
```

**Errors**: `401`, `503 turn_not_configured`.

---

### 6. Health & Monitoring

#### Public Health Check — `GET /health`
Unauthenticated.
```json
{ "status": "ok" }
```

#### Monitoring HTML Page — `GET /status`
Protected by HTTP Basic Auth (`STATUS_USER` / `STATUS_PASS`). Returns embedded Persian RTL HTML (with offline embedded Vazirmatn font) polling `/status.json` every 5 seconds.

#### Embedded Status Font — `GET /status/fonts/{file}`
Protected by HTTP Basic Auth. Serves only allowlisted embedded `Vazirmatn` WOFF2 font subsets (`vazirmatn-arabic-400-normal.woff2`, `vazirmatn-arabic-700-normal.woff2`, `vazirmatn-latin-400-normal.woff2`, `vazirmatn-latin-700-normal.woff2`).

#### Monitoring JSON — `GET /status.json`
Protected by HTTP Basic Auth. Returns aggregate metrics only (zero user codes, names, or payloads).
```json
{
  "status": "ok",
  "version": "1.1.0",
  "uptime_seconds": 3612,
  "registered_users": 12,
  "online_users": 4,
  "queued_messages": 2,
  "pending_missed_calls": 1,
  "stored_blobs": 3,
  "stored_blob_bytes": 148290,
  "coturn": { "reachable": true, "latency_ms": 1 },
  "memory": {
    "process_alloc_bytes": 6241920,
    "process_sys_bytes": 18219008,
    "system_total_bytes": 512000000,
    "system_used_bytes": 142000000,
    "system_used_percent": 27.73
  },
  "disk": {
    "total_bytes": 10737418240,
    "used_bytes": 2147483648,
    "free_bytes": 8589934592,
    "used_percent": 20.0
  }
}
```

---

## WebSocket API (`GET /ws`)

Preferred authentication header (prevents tokens from appearing in proxy URL logs):
```http
Authorization: Bearer <auth_token>
```
Fallback query parameter (for clients that cannot set WS headers): `wss://<host>/ws?token=<auth_token>`.

On connect, the server immediately sends:
1. `presence_snapshot` for all accepted contacts.
2. All queued `message_receive` items in chronological order.
3. All pending `missed_call` events in chronological order.

### Keepalive (`ping` / `pong`)
The server sends protocol-level WebSocket Ping frames every 25s (60s read deadline). Clients may also send JSON heartbeats:

Client → Server:
```json
{ "type": "ping" }
```
Server → Client:
```json
{ "type": "pong", "ts": 1766100100000 }
```

### Presence
Server → Client (on connect):
```json
{
  "type": "presence_snapshot",
  "contacts": [
    { "code": "R9T4W", "online": true, "last_seen": 1766100100000 }
  ],
  "ts": 1766100100000
}
```
Server → Client (on contact state change):
```json
{ "type": "presence", "code": "R9T4W", "online": false, "ts": 1766100200000 }
```

### Contact Notifications
Server → Client:
```json
{ "type": "contact_request", "from": "N5H8Q", "ts": 1766100200000 }
```
```json
{ "type": "contact_accepted", "code": "N5H8Q", "online": true, "ts": 1766100250000 }
```

### Encrypted Messaging

Client → Server (`message_send`):
- `kind`: `"text"`, `"file"`, or `"voice"`
- `client_msg_id`: unique client ID (used for retry deduplication)
- `ciphertext`: base64-encoded encrypted payload (max 64KB default)
- `blob_id`: optional UUID returned from `POST /blobs`

```json
{
  "type": "message_send",
  "client_msg_id": "cli-001",
  "to": "R9T4W",
  "kind": "text",
  "ciphertext": "AQIDBAUG...",
  "blob_id": ""
}
```

Server → Sender (`message_sent`):
```json
{
  "type": "message_sent",
  "client_msg_id": "cli-001",
  "msg_id": "9f6e2d1a-4b1c-4d3e-8f2a-1b2c3d4e5f6a",
  "to": "R9T4W",
  "delivered_now": true,
  "duplicate": false,
  "ts": 1766100300000
}
```

Server → Recipient (`message_receive`):
```json
{
  "type": "message_receive",
  "msg_id": "9f6e2d1a-4b1c-4d3e-8f2a-1b2c3d4e5f6a",
  "from": "K7M2P",
  "kind": "text",
  "ciphertext": "AQIDBAUG...",
  "ts": 1766100300000
}
```

Recipient → Server (`message_ack` — deletes message from server):
```json
{
  "type": "message_ack",
  "msg_id": "9f6e2d1a-4b1c-4d3e-8f2a-1b2c3d4e5f6a"
}
```

Server → Sender (`message_delivered`):
```json
{
  "type": "message_delivered",
  "msg_id": "9f6e2d1a-4b1c-4d3e-8f2a-1b2c3d4e5f6a",
  "by": "R9T4W",
  "ts": 1766100301000
}
```

### Voice Call Signaling (WebRTC)

All call messages require `call_id` matching an active/ringing call (for `call_invite`, the caller creates a new unique `call_id`). Only the two participants may relay signals for a given `call_id`.

1. **Invite** (`call_invite`) — Caller → Server → Callee
```json
{
  "type": "call_invite",
  "call_id": "call-550e8400-e29b",
  "to": "R9T4W",
  "sdp": "v=0\r\n..."
}
```
Delivered to Callee with `"from": "K7M2P"` instead of `"to"`.

2. **Ringing** (`call_ringing`) — Callee → Server → Caller
```json
{ "type": "call_ringing", "call_id": "call-550e8400-e29b" }
```

3. **Accept** (`call_accept`) — Callee → Server → Caller
```json
{
  "type": "call_accept",
  "call_id": "call-550e8400-e29b",
  "sdp": "v=0\r\n..."
}
```

4. **Reject** (`call_reject`) — Callee → Server → Caller
```json
{ "type": "call_reject", "call_id": "call-550e8400-e29b", "reason": "declined" }
```

5. **Busy** (`call_busy`) — Callee or Server → Caller
```json
{ "type": "call_busy", "call_id": "call-550e8400-e29b" }
```

6. **Cancel** (`call_cancel`) — Caller or Server (timeout/disconnect) → Callee
```json
{ "type": "call_cancel", "call_id": "call-550e8400-e29b", "reason": "cancelled" }
```

7. **End** (`call_end`) — Either participant → Server → Peer
```json
{ "type": "call_end", "call_id": "call-550e8400-e29b", "reason": "hangup" }
```

8. **ICE Candidate** (`ice_candidate`) — Either participant → Server → Peer
```json
{
  "type": "ice_candidate",
  "call_id": "call-550e8400-e29b",
  "candidate": {
    "candidate": "candidate:1 1 UDP 2122260223 198.51.100.1 50000 typ host",
    "sdpMid": "0",
    "sdpMLineIndex": 0
  }
}
```

9. **Missed Call** (offline callee or 30s no-answer timeout)

Server → Caller (`call_missed` — prompt user to record a voice note):
```json
{
  "type": "call_missed",
  "call_id": "call-550e8400-e29b",
  "to": "R9T4W",
  "reason": "offline",
  "ts": 1766100400000
}
```
(`reason` is `"offline"` or `"no_answer"`.)

Server → Callee (`missed_call` — queued if offline, delivered on reconnect):
```json
{
  "type": "missed_call",
  "event_id": "d290f1ee-6c54-4b01-90e6-d701748f0851",
  "call_id": "call-550e8400-e29b",
  "from": "K7M2P",
  "reason": "no_answer",
  "ts": 1766100430000
}
```

Callee → Server (`event_ack` — deletes missed call record):
```json
{
  "type": "event_ack",
  "event_id": "d290f1ee-6c54-4b01-90e6-d701748f0851"
}
```

### Error Frame
Server → Client:
```json
{
  "type": "error",
  "error": "not_an_accepted_contact",
  "ref": "cli-001",
  "ts": 1766100500000
}
```

---

## Android Certificate Pinning (Self-Signed Option)

When running without a domain using `deploy/gen-self-signed.sh`, configure OkHttp with the printed `sha256/...` SPKI pin:

```kotlin
val pinner = CertificatePinner.Builder()
    .add("YOUR_SERVER_IP", "sha256/PRINTED_SPKI_PIN_HERE")
    .build()

val client = OkHttpClient.Builder()
    .certificatePinner(pinner)
    .pingInterval(25, TimeUnit.SECONDS)
    .build()
```

For full self-signed IP support, also bundle the generated `server.crt` in `res/raw/` and attach it via a custom `TrustManager` (prefer Let's Encrypt with a domain whenever possible).
