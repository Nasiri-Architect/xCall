// scripts/test_call.go
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

type regResult struct {
	Code      string `json:"code"`
	AuthToken string `json:"auth_token"`
}

func mustRegister(baseURL string) regResult {
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	xPub := make([]byte, 32)
	_, _ = rand.Read(xPub)
	body, _ := json.Marshal(map[string]string{
		"ed25519_public_key": base64.StdEncoding.EncodeToString(edPub),
		"x25519_public_key":  base64.StdEncoding.EncodeToString(xPub),
	})
	resp, err := http.Post(baseURL+"/register", "application/json", bytes.NewReader(body))
	if err != nil {
		fatal("register request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(resp.Body)
		fatal("register returned %d: %s", resp.StatusCode, string(b))
	}
	var out regResult
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		fatal("decode register response: %v", err)
	}
	return out
}

func mustPostJSON(url, token string, payload any, wantStatus int) {
	b, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST", url, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fatal("POST %s failed: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != wantStatus {
		data, _ := io.ReadAll(resp.Body)
		fatal("POST %s expected %d got %d: %s", url, wantStatus, resp.StatusCode, string(data))
	}
}

func mustDialWS(baseURL, token string) *websocket.Conn {
	wsURL := strings.Replace(baseURL, "https://", "wss://", 1)
	wsURL = strings.Replace(wsURL, "http://", "ws://", 1) + "/ws"
	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+token)
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err != nil {
		fatal("WS dial failed: %v", err)
	}
	return conn
}

func waitFor(conn *websocket.Conn, eventType string) map[string]any {
	deadline := time.Now().Add(10 * time.Second)
	for {
		_ = conn.SetReadDeadline(deadline)
		var msg map[string]any
		if err := conn.ReadJSON(&msg); err != nil {
			fatal("error waiting for %s: %v", eventType, err)
		}
		if t, _ := msg["type"].(string); t == eventType {
			return msg
		}
	}
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "FAIL: "+format+"\n", args...)
	os.Exit(1)
}

func main() {
	baseURL := flag.String("url", "http://127.0.0.1:8080", "Base URL of running relay server")
	flag.Parse()
	url := strings.TrimRight(*baseURL, "/")

	fmt.Println("1) Registering two test users...")
	alice := mustRegister(url)
	bob := mustRegister(url)
	fmt.Printf("   Alice=%s Bob=%s\n", alice.Code, bob.Code)

	fmt.Println("2) Linking contacts (request + accept)...")
	mustPostJSON(url+"/contacts/request", alice.AuthToken, map[string]string{"code": bob.Code}, http.StatusAccepted)
	mustPostJSON(url+"/contacts/accept", bob.AuthToken, map[string]string{"code": alice.Code}, http.StatusOK)

	fmt.Println("3) Connecting WebSocket clients...")
	wsA := mustDialWS(url, alice.AuthToken)
	defer wsA.Close()
	wsB := mustDialWS(url, bob.AuthToken)
	defer wsB.Close()
	waitFor(wsA, "presence_snapshot")
	waitFor(wsB, "presence_snapshot")

	callID := fmt.Sprintf("smoke-call-%d", time.Now().UnixNano())
	fmt.Println("4) Simulating voice call signaling (invite -> ringing -> accept -> ice -> end)...")
	_ = wsA.WriteJSON(map[string]any{
		"type":    "call_invite",
		"call_id": callID,
		"to":      bob.Code,
		"sdp":     "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=offer\r\n",
	})
	waitFor(wsB, "call_invite")

	_ = wsB.WriteJSON(map[string]any{"type": "call_ringing", "call_id": callID})
	waitFor(wsA, "call_ringing")

	_ = wsB.WriteJSON(map[string]any{
		"type":    "call_accept",
		"call_id": callID,
		"sdp":     "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=answer\r\n",
	})
	waitFor(wsA, "call_accept")

	_ = wsA.WriteJSON(map[string]any{
		"type":      "ice_candidate",
		"call_id":   callID,
		"candidate": map[string]any{"candidate": "candidate:1 1 UDP 2122260223 192.0.2.1 50000 typ host", "sdpMid": "0", "sdpMLineIndex": 0},
	})
	waitFor(wsB, "ice_candidate")

	_ = wsA.WriteJSON(map[string]any{
		"type":    "call:renegotiate",
		"callId":  callID,
		"sdpType": "offer",
		"sdp":     "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=reneg-offer\r\n",
	})
	waitFor(wsB, "call:renegotiate")

	_ = wsB.WriteJSON(map[string]any{
		"type":    "call:renegotiate",
		"callId":  callID,
		"sdpType": "answer",
		"sdp":     "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=reneg-answer\r\n",
	})
	waitFor(wsA, "call:renegotiate")

	_ = wsA.WriteJSON(map[string]any{
		"type":   "call:ice_restart",
		"callId": callID,
		"sdp":    "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=ice-restart\r\n",
	})
	waitFor(wsB, "call:ice_restart")

	_ = wsB.WriteJSON(map[string]any{"type": "call_end", "call_id": callID, "reason": "completed"})
	waitFor(wsA, "call_end")

	fmt.Println("5) Testing encrypted message relay and ack...")
	_ = wsA.WriteJSON(map[string]any{
		"type":          "message_send",
		"client_msg_id": "smoke-msg-1",
		"to":            bob.Code,
		"kind":          "text",
		"ciphertext":    base64.StdEncoding.EncodeToString([]byte("ciphertext-smoke")),
	})
	waitFor(wsA, "message_sent")
	rcv := waitFor(wsB, "message_receive")
	msgID, _ := rcv["msg_id"].(string)
	_ = wsB.WriteJSON(map[string]any{"type": "message_ack", "msg_id": msgID})
	waitFor(wsA, "message_delivered")

	fmt.Println("6) Testing encrypted blob upload, download, and auto-delete...")
	payload := []byte("encrypted-voice-blob-smoke-test")
	upReq, _ := http.NewRequest("POST", url+"/blobs", bytes.NewReader(payload))
	upReq.Header.Set("Authorization", "Bearer "+alice.AuthToken)
	upReq.Header.Set("X-Recipient", bob.Code)
	upReq.Header.Set("X-Blob-Kind", "voice")
	upResp, err := http.DefaultClient.Do(upReq)
	if err != nil || upResp.StatusCode != http.StatusCreated {
		fatal("blob upload failed: err=%v resp=%v", err, upResp)
	}
	var upOut struct {
		BlobID string `json:"blob_id"`
	}
	_ = json.NewDecoder(upResp.Body).Decode(&upOut)
	_ = upResp.Body.Close()

	dlReq, _ := http.NewRequest("GET", url+"/blobs/"+upOut.BlobID, nil)
	dlReq.Header.Set("Authorization", "Bearer "+bob.AuthToken)
	dlResp, err := http.DefaultClient.Do(dlReq)
	if err != nil || dlResp.StatusCode != http.StatusOK {
		fatal("blob download failed: err=%v", err)
	}
	got, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if !bytes.Equal(got, payload) {
		fatal("blob bytes mismatch")
	}

	dlReq2, _ := http.NewRequest("GET", url+"/blobs/"+upOut.BlobID, nil)
	dlReq2.Header.Set("Authorization", "Bearer "+bob.AuthToken)
	dlResp2, err := http.DefaultClient.Do(dlReq2)
	if err != nil {
		fatal("second blob check failed: %v", err)
	}
	_ = dlResp2.Body.Close()
	if dlResp2.StatusCode != http.StatusNotFound {
		fatal("expected 404 after download deletion, got %d", dlResp2.StatusCode)
	}

	fmt.Println("PASS: All signaling, messaging, and blob checks succeeded.")
}
