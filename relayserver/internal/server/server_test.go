// internal/server/server_test.go
package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/example/relayserver/internal/config"
	"github.com/example/relayserver/internal/store"
	"github.com/gorilla/websocket"
)

type testEnv struct {
	srv    *Server
	ts     *httptest.Server
	client *http.Client
}

func newTestEnv(t *testing.T, ringTimeout time.Duration, regLimit int) *testEnv {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{
		ListenAddr:            "127.0.0.1:0",
		DataDir:               dir,
		DBPath:                filepath.Join(dir, "relay.db"),
		BlobsDir:              filepath.Join(dir, "blobs"),
		TrustProxy:            false,
		RegisterRatePerHour:   regLimit,
		ContactReqRatePerHour: 20,
		CallSignalRatePerMin:  6,
		MaxBlobSizeBytes:      1024 * 1024,
		MaxTotalBlobBytes:     4 * 1024 * 1024,
		MaxMessageBytes:       64 * 1024,
		MaxSDPBytes:           128 * 1024,
		BlobTTLDays:           30,
		CallRingTimeout:       ringTimeout,
		CleanupInterval:       time.Hour,
		WSPingInterval:        20 * time.Second,
		WSPongWait:            40 * time.Second,
		WSWriteWait:           5 * time.Second,
		TurnSecret:            "test-turn-shared-secret",
		TurnTTLSeconds:        3600,
		TurnURLs:              []string{"turn:127.0.0.1:3478?transport=udp"},
		CoturnProbeAddr:       "127.0.0.1:1",
		CoturnProbeTimeout:    200 * time.Millisecond,
		StatusUser:            "admin",
		StatusPass:            "s3cr3t-pass",
		LogLevel:              "error",
	}

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	srv, err := New(cfg, st, logger)
	if err != nil {
		_ = st.Close()
		t.Fatalf("server.New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())

	t.Cleanup(func() {
		srv.Shutdown()
		ts.Close()
		_ = st.Close()
	})

	return &testEnv{srv: srv, ts: ts, client: ts.Client()}
}

func (e *testEnv) register(t *testing.T) registerResponse {
	t.Helper()
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	xPub := make([]byte, 32)
	_, _ = rand.Read(xPub)

	body, _ := json.Marshal(map[string]string{
		"ed25519_public_key": base64.StdEncoding.EncodeToString(edPub),
		"x25519_public_key":  base64.StdEncoding.EncodeToString(xPub),
	})
	resp, err := e.client.Post(e.ts.URL+"/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /register: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", resp.StatusCode)
	}
	var out registerResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (e *testEnv) doJSON(t *testing.T, method, path, token string, payload any) *http.Response {
	t.Helper()
	var reader io.Reader
	if payload != nil {
		b, _ := json.Marshal(payload)
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, e.ts.URL+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp
}

func (e *testEnv) dialWS(t *testing.T, token string) *websocket.Conn {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(e.ts.URL, "http") + "/ws"
	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+token)
	conn, resp, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("WS dial failed (status %d): %v", status, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func readEventType(t *testing.T, conn *websocket.Conn, want string, timeout time.Duration) map[string]any {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		_ = conn.SetReadDeadline(deadline)
		var msg map[string]any
		if err := conn.ReadJSON(&msg); err != nil {
			t.Fatalf("waiting for %q failed: %v", want, err)
		}
		if typ, _ := msg["type"].(string); typ == want {
			return msg
		}
	}
}

func TestRegisterRateLimitAndKeysAuthorization(t *testing.T) {
	env := newTestEnv(t, 30*time.Second, 2)
	u1 := env.register(t)
	u2 := env.register(t)

	// 3rd registration from same IP must hit rate limit.
	body, _ := json.Marshal(map[string]string{
		"ed25519_public_key": u1.Ed25519PublicKey,
		"x25519_public_key":  u1.X25519PublicKey,
	})
	resp, err := env.client.Post(env.ts.URL+"/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 rate limit, got %d", resp.StatusCode)
	}

	// Keys must be forbidden before contact acceptance.
	resp = env.doJSON(t, "GET", "/users/"+u2.Code+"/keys", u1.AuthToken, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 before contact accept, got %d", resp.StatusCode)
	}

	// Request + accept.
	resp = env.doJSON(t, "POST", "/contacts/request", u1.AuthToken, map[string]string{"code": u2.Code})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", resp.StatusCode)
	}
	resp = env.doJSON(t, "POST", "/contacts/accept", u2.AuthToken, map[string]string{"code": u1.Code})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	// Keys now accessible.
	resp = env.doJSON(t, "GET", "/users/"+u2.Code+"/keys", u1.AuthToken, nil)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after accept, got %d", resp.StatusCode)
	}
}

func TestMessagingQueueCallSignalingAndTimeout(t *testing.T) {
	env := newTestEnv(t, 250*time.Millisecond, 10)
	a := env.register(t)
	b := env.register(t)

	// Pair A and B as contacts.
	r1 := env.doJSON(t, "POST", "/contacts/request", a.AuthToken, map[string]string{"code": b.Code})
	_ = r1.Body.Close()
	r2 := env.doJSON(t, "POST", "/contacts/accept", b.AuthToken, map[string]string{"code": a.Code})
	_ = r2.Body.Close()

	wsA := env.dialWS(t, a.AuthToken)
	_ = readEventType(t, wsA, "presence_snapshot", 2*time.Second)

	// 1. Send encrypted message while B is offline -> queued.
	ct := base64.StdEncoding.EncodeToString([]byte("encrypted-hello"))
	if err := wsA.WriteJSON(map[string]any{
		"type":          "message_send",
		"client_msg_id": "m-offline-1",
		"to":            b.Code,
		"kind":          "text",
		"ciphertext":    ct,
	}); err != nil {
		t.Fatal(err)
	}
	sentEv := readEventType(t, wsA, "message_sent", 2*time.Second)
	if sentEv["delivered_now"] != false {
		t.Fatalf("expected delivered_now=false while offline, got %v", sentEv["delivered_now"])
	}

	// 2. Call B while offline -> immediate call_missed(offline).
	if err := wsA.WriteJSON(map[string]any{
		"type":    "call_invite",
		"call_id": "call-offline",
		"to":      b.Code,
		"sdp":     "v=0-offer",
	}); err != nil {
		t.Fatal(err)
	}
	missedA := readEventType(t, wsA, "call_missed", 2*time.Second)
	if missedA["reason"] != "offline" {
		t.Fatalf("expected offline missed call, got %v", missedA)
	}

	// 3. B connects -> receives queued message and missed_call event.
	wsB := env.dialWS(t, b.AuthToken)
	rcv := readEventType(t, wsB, "message_receive", 2*time.Second)
	msgID, _ := rcv["msg_id"].(string)
	if msgID == "" {
		t.Fatalf("missing msg_id in %+v", rcv)
	}
	missedB := readEventType(t, wsB, "missed_call", 2*time.Second)
	eventID, _ := missedB["event_id"].(string)
	if missedB["reason"] != "offline" || eventID == "" {
		t.Fatalf("unexpected missed_call event: %+v", missedB)
	}

	// Ack message and missed call event.
	_ = wsB.WriteJSON(map[string]any{"type": "message_ack", "msg_id": msgID})
	_ = wsB.WriteJSON(map[string]any{"type": "event_ack", "event_id": eventID})
	delivered := readEventType(t, wsA, "message_delivered", 2*time.Second)
	if delivered["msg_id"] != msgID {
		t.Fatalf("expected delivery receipt for %s, got %+v", msgID, delivered)
	}

	// 4. Online call ring timeout -> call_missed(no_answer) to A and call_cancel(timeout) to B.
	if err := wsA.WriteJSON(map[string]any{
		"type":    "call_invite",
		"call_id": "call-timeout",
		"to":      b.Code,
		"sdp":     "v=0-offer-2",
	}); err != nil {
		t.Fatal(err)
	}
	_ = readEventType(t, wsB, "call_invite", 2*time.Second)
	timeoutA := readEventType(t, wsA, "call_missed", 2*time.Second)
	if timeoutA["reason"] != "no_answer" {
		t.Fatalf("expected no_answer, got %+v", timeoutA)
	}
	_ = readEventType(t, wsB, "call_cancel", 2*time.Second)

	// 5. Full accepted call flow.
	_ = wsA.WriteJSON(map[string]any{"type": "call_invite", "call_id": "call-ok", "to": b.Code, "sdp": "offer"})
	_ = readEventType(t, wsB, "call_invite", 2*time.Second)
	_ = wsB.WriteJSON(map[string]any{"type": "call_ringing", "call_id": "call-ok"})
	_ = readEventType(t, wsA, "call_ringing", 2*time.Second)
	_ = wsB.WriteJSON(map[string]any{"type": "call_accept", "call_id": "call-ok", "sdp": "answer"})
	_ = readEventType(t, wsA, "call_accept", 2*time.Second)
	_ = wsA.WriteJSON(map[string]any{"type": "ice_candidate", "call_id": "call-ok", "candidate": map[string]any{"candidate": "cand1"}})
	_ = readEventType(t, wsB, "ice_candidate", 2*time.Second)
	_ = wsB.WriteJSON(map[string]any{"type": "call_end", "call_id": "call-ok", "reason": "hangup"})
	_ = readEventType(t, wsA, "call_end", 2*time.Second)
}

func TestBlobsTurnAndStatusEndpoints(t *testing.T) {
	env := newTestEnv(t, 30*time.Second, 10)
	a := env.register(t)
	b := env.register(t)
	c := env.register(t)

	// Pair A and B only.
	r1 := env.doJSON(t, "POST", "/contacts/request", a.AuthToken, map[string]string{"code": b.Code})
	_ = r1.Body.Close()
	r2 := env.doJSON(t, "POST", "/contacts/accept", b.AuthToken, map[string]string{"code": a.Code})
	_ = r2.Body.Close()

	// Upload blob from A to B.
	blobPayload := []byte("fake-e2ee-voice-note-bytes")
	req, _ := http.NewRequest("POST", env.ts.URL+"/blobs", bytes.NewReader(blobPayload))
	req.Header.Set("Authorization", "Bearer "+a.AuthToken)
	req.Header.Set("X-Recipient", b.Code)
	req.Header.Set("X-Blob-Kind", "voice")
	upResp, err := env.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 upload, got %d", upResp.StatusCode)
	}
	var upOut struct {
		BlobID string `json:"blob_id"`
	}
	_ = json.NewDecoder(upResp.Body).Decode(&upOut)

	// C cannot download B's blob.
	denyResp := env.doJSON(t, "GET", "/blobs/"+upOut.BlobID, c.AuthToken, nil)
	_ = denyResp.Body.Close()
	if denyResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized blob recipient, got %d", denyResp.StatusCode)
	}

	// B downloads blob and receives exact bytes.
	dlResp := env.doJSON(t, "GET", "/blobs/"+upOut.BlobID, b.AuthToken, nil)
	gotBytes, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK || !bytes.Equal(gotBytes, blobPayload) {
		t.Fatalf("blob download mismatch: status=%d bytes=%q", dlResp.StatusCode, string(gotBytes))
	}

	// Second download must return 404 (auto-deleted after delivery).
	dlResp2 := env.doJSON(t, "GET", "/blobs/"+upOut.BlobID, b.AuthToken, nil)
	_ = dlResp2.Body.Close()
	if dlResp2.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after auto-delete, got %d", dlResp2.StatusCode)
	}

	// Verify TURN HMAC-SHA1 credentials.
	turnResp := env.doJSON(t, "GET", "/turn-credentials", a.AuthToken, nil)
	defer turnResp.Body.Close()
	var turnData struct {
		Username string   `json:"username"`
		Password string   `json:"password"`
		TTL      int      `json:"ttl"`
		URLs     []string `json:"urls"`
	}
	if err := json.NewDecoder(turnResp.Body).Decode(&turnData); err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha1.New, []byte("test-turn-shared-secret"))
	_, _ = mac.Write([]byte(turnData.Username))
	wantPass := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if turnData.Password != wantPass {
		t.Fatalf("TURN password HMAC mismatch")
	}

	// Verify /health (no auth).
	healthResp, err := env.client.Get(env.ts.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /health, got %d", healthResp.StatusCode)
	}

	// Verify /status requires Basic Auth.
	unauthStatus, _ := env.client.Get(env.ts.URL + "/status")
	_ = unauthStatus.Body.Close()
	if unauthStatus.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /status, got %d", unauthStatus.StatusCode)
	}

	// Verify /status.json leaks no user codes.
	sReq, _ := http.NewRequest("GET", env.ts.URL+"/status.json", nil)
	sReq.SetBasicAuth("admin", "s3cr3t-pass")
	sResp, err := env.client.Do(sReq)
	if err != nil {
		t.Fatal(err)
	}
	sBody, _ := io.ReadAll(sResp.Body)
	_ = sResp.Body.Close()
	if sResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /status.json, got %d", sResp.StatusCode)
	}
	text := string(sBody)
	if strings.Contains(text, a.Code) || strings.Contains(text, b.Code) || strings.Contains(text, c.Code) {
		t.Fatalf("/status.json must never leak user codes: %s", text)
	}
}

func TestActiveCallRenegotiateICERestartAndLargeVideoSDP(t *testing.T) {
	env := newTestEnv(t, 30*time.Second, 10)
	a := env.register(t)
	b := env.register(t)
	c := env.register(t)

	// Pair A and B only.
	r1 := env.doJSON(t, "POST", "/contacts/request", a.AuthToken, map[string]string{"code": b.Code})
	_ = r1.Body.Close()
	r2 := env.doJSON(t, "POST", "/contacts/accept", b.AuthToken, map[string]string{"code": a.Code})
	_ = r2.Body.Close()

	wsA := env.dialWS(t, a.AuthToken)
	wsB := env.dialWS(t, b.AuthToken)
	wsC := env.dialWS(t, c.AuthToken)
	_ = readEventType(t, wsA, "presence_snapshot", 2*time.Second)
	_ = readEventType(t, wsB, "presence_snapshot", 2*time.Second)
	_ = readEventType(t, wsC, "presence_snapshot", 2*time.Second)

	// Start ringing call with a ~70KB video SDP.
	callID := "call-video-1"
	largeSDP := "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\n" + strings.Repeat("a=fmtp:96 level-asymmetry-allowed=1\r\n", 1900)
	if len(largeSDP) < 64*1024 {
		t.Fatalf("expected test SDP >= 64KB, got %d", len(largeSDP))
	}

	if err := wsA.WriteJSON(map[string]any{
		"type":    "call_invite",
		"call_id": callID,
		"to":      b.Code,
		"sdp":     largeSDP,
	}); err != nil {
		t.Fatal(err)
	}
	inv := readEventType(t, wsB, "call_invite", 2*time.Second)
	if gotSDP, _ := inv["sdp"].(string); gotSDP != largeSDP {
		t.Fatalf("large call_invite SDP mismatch (got len %d, want %d)", len(gotSDP), len(largeSDP))
	}

	// Renegotiate while call is still ringing must fail with call_not_active.
	if err := wsA.WriteJSON(map[string]any{
		"type":    "call:renegotiate",
		"callId":  callID,
		"sdpType": "offer",
		"sdp":     "v=0-reneg",
	}); err != nil {
		t.Fatal(err)
	}
	errEv := readEventType(t, wsA, "error", 2*time.Second)
	if errEv["error"] != "call_not_active" {
		t.Fatalf("expected call_not_active while ringing, got %+v", errEv)
	}

	// Accept call with large video answer SDP.
	if err := wsB.WriteJSON(map[string]any{
		"type":    "call_accept",
		"call_id": callID,
		"sdp":     largeSDP,
	}); err != nil {
		t.Fatal(err)
	}
	_ = readEventType(t, wsA, "call_accept", 2*time.Second)

	// Non-participant C must be rejected with not_call_participant.
	if err := wsC.WriteJSON(map[string]any{
		"type":    "call:renegotiate",
		"callId":  callID,
		"sdpType": "offer",
		"sdp":     "v=0-hijack",
	}); err != nil {
		t.Fatal(err)
	}
	errC := readEventType(t, wsC, "error", 2*time.Second)
	if errC["error"] != "not_call_participant" {
		t.Fatalf("expected not_call_participant for C, got %+v", errC)
	}

	// Invalid sdpType must be rejected.
	if err := wsA.WriteJSON(map[string]any{
		"type":    "call:renegotiate",
		"callId":  callID,
		"sdpType": "pranswer",
		"sdp":     "v=0-bad",
	}); err != nil {
		t.Fatal(err)
	}
	errType := readEventType(t, wsA, "error", 2*time.Second)
	if errType["error"] != "invalid_sdp_type" {
		t.Fatalf("expected invalid_sdp_type, got %+v", errType)
	}

	// Active call renegotiation (offer A -> B) with 70KB SDP succeeds and stamps server-side "from".
	if err := wsA.WriteJSON(map[string]any{
		"type":    "call:renegotiate",
		"callId":  callID,
		"from":    c.Code, // spoofed; server must overwrite with a.Code
		"sdpType": "offer",
		"sdp":     largeSDP,
	}); err != nil {
		t.Fatal(err)
	}
	renegB := readEventType(t, wsB, "call:renegotiate", 2*time.Second)
	if renegB["callId"] != callID || renegB["from"] != a.Code || renegB["sdpType"] != "offer" || renegB["sdp"] != largeSDP {
		t.Fatalf("unexpected call:renegotiate frame: callId=%v from=%v sdpType=%v sdpLen=%d", renegB["callId"], renegB["from"], renegB["sdpType"], len(renegB["sdp"].(string)))
	}

	// Active call renegotiation (answer B -> A).
	if err := wsB.WriteJSON(map[string]any{
		"type":    "call:renegotiate",
		"callId":  callID,
		"sdpType": "answer",
		"sdp":     "v=0-reneg-answer",
	}); err != nil {
		t.Fatal(err)
	}
	renegA := readEventType(t, wsA, "call:renegotiate", 2*time.Second)
	if renegA["callId"] != callID || renegA["from"] != b.Code || renegA["sdpType"] != "answer" || renegA["sdp"] != "v=0-reneg-answer" {
		t.Fatalf("unexpected call:renegotiate answer: %+v", renegA)
	}

	// Active call ICE restart (A -> B) succeeds and stamps server-side "from".
	if err := wsA.WriteJSON(map[string]any{
		"type":   "call:ice_restart",
		"callId": callID,
		"from":   c.Code, // spoofed; server must overwrite with a.Code
		"sdp":    largeSDP,
	}); err != nil {
		t.Fatal(err)
	}
	iceB := readEventType(t, wsB, "call:ice_restart", 2*time.Second)
	if iceB["callId"] != callID || iceB["from"] != a.Code || iceB["sdp"] != largeSDP {
		t.Fatalf("unexpected call:ice_restart frame: callId=%v from=%v", iceB["callId"], iceB["from"])
	}

	// A has used 4 of 6 allowed active-call frames (ringing reneg, invalid sdpType, valid reneg, valid ice_restart).
	// Consume remaining 2 quota units, then verify the 7th returns rate_limit_exceeded.
	for i := 0; i < 2; i++ {
		_ = wsA.WriteJSON(map[string]any{
			"type":   "call:ice_restart",
			"callId": callID,
			"sdp":    "v=0-ice-ok",
		})
		_ = readEventType(t, wsB, "call:ice_restart", 2*time.Second)
	}
	_ = wsA.WriteJSON(map[string]any{
		"type":   "call:ice_restart",
		"callId": callID,
		"sdp":    "v=0-ice-over-limit",
	})
	rlErr := readEventType(t, wsA, "error", 2*time.Second)
	if rlErr["error"] != "rate_limit_exceeded" {
		t.Fatalf("expected rate_limit_exceeded, got %+v", rlErr)
	}

	// Clean call teardown using existing call_end frame.
	_ = wsB.WriteJSON(map[string]any{"type": "call_end", "call_id": callID, "reason": "hangup"})
	_ = readEventType(t, wsA, "call_end", 2*time.Second)
}
