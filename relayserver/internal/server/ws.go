// internal/server/ws.go
package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/example/relayserver/internal/auth"
	"github.com/example/relayserver/internal/store"
	"github.com/gorilla/websocket"
)

const (
	wsSendBufferSize = 128
	maxCallIDLength  = 64
	maxReasonLength  = 64
	maxCandidateSize = 8 * 1024
)

type wsClient struct {
	code      string
	conn      *websocket.Conn
	send      chan []byte
	done      chan struct{}
	closeOnce sync.Once
}

func (c *wsClient) close() {
	c.closeOnce.Do(func() {
		close(c.done)
		_ = c.conn.Close()
	})
}

func (c *wsClient) enqueue(data []byte) bool {
	select {
	case c.send <- data:
		return true
	case <-c.done:
		return false
	default:
		return false
	}
}

func (c *wsClient) enqueueWait(data []byte, timeout time.Duration) bool {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case c.send <- data:
		return true
	case <-c.done:
		return false
	case <-timer.C:
		return false
	}
}

type activeCall struct {
	callID    string
	caller    string
	callee    string
	state     string // "ringing" | "active"
	startedAt int64
	timer     *time.Timer
}

type wsInbound struct {
	Type         string          `json:"type"`
	To           string          `json:"to,omitempty"`
	ClientMsgID  string          `json:"client_msg_id,omitempty"`
	MsgID        string          `json:"msg_id,omitempty"`
	EventID      string          `json:"event_id,omitempty"`
	Kind         string          `json:"kind,omitempty"`
	Ciphertext   string          `json:"ciphertext,omitempty"`
	BlobID       string          `json:"blob_id,omitempty"`
	CallID       string          `json:"call_id,omitempty"`
	CallIDCamel  string          `json:"callId,omitempty"`
	SDP          string          `json:"sdp,omitempty"`
	SDPType      string          `json:"sdpType,omitempty"`
	SDPTypeSnake string          `json:"sdp_type,omitempty"`
	Candidate    json.RawMessage `json:"candidate,omitempty"`
	Reason       string          `json:"reason,omitempty"`
}

func wsUpgrader() websocket.Upgrader {
	return websocket.Upgrader{
		ReadBufferSize:  4096,
		WriteBufferSize: 4096,
		CheckOrigin: func(r *http.Request) bool {
			origin := strings.TrimSpace(r.Header.Get("Origin"))
			// Native mobile clients typically omit the Origin header.
			if origin == "" {
				return true
			}
			u, err := url.Parse(origin)
			if err != nil {
				return false
			}
			return strings.EqualFold(u.Host, r.Host)
		},
	}
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	me := currentUser(r)
	upgrader := wsUpgrader()
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	maxPayload := s.cfg.MaxMessageBytes
	if s.cfg.MaxSDPBytes > maxPayload {
		maxPayload = s.cfg.MaxSDPBytes
	}
	readLimit := int64(maxPayload) + 64*1024
	if readLimit < 192*1024 {
		readLimit = 192 * 1024
	}
	conn.SetReadLimit(readLimit)

	client := &wsClient{
		code: me.Code,
		conn: conn,
		send: make(chan []byte, wsSendBufferSize),
		done: make(chan struct{}),
	}

	old := s.registerClient(client)
	if old != nil {
		old.close()
	}

	_ = s.store.UpdateLastSeen(context.Background(), me.Code, time.Now().UnixMilli())

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.writePump(client)
	}()

	s.sendInitialState(client)
	s.broadcastPresence(me.Code, true)

	s.readPump(client)
	client.close()
	wg.Wait()

	removed := s.unregisterClient(client)
	if removed {
		_ = s.store.UpdateLastSeen(context.Background(), me.Code, time.Now().UnixMilli())
		s.handleDisconnectCalls(me.Code)
		s.broadcastPresence(me.Code, false)
	}
}

func (s *Server) registerClient(c *wsClient) *wsClient {
	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()
	old := s.clients[c.code]
	s.clients[c.code] = c
	return old
}

func (s *Server) unregisterClient(c *wsClient) bool {
	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()
	if cur, ok := s.clients[c.code]; ok && cur == c {
		delete(s.clients, c.code)
		return true
	}
	return false
}

func (s *Server) isOnline(code string) bool {
	s.clientsMu.RLock()
	defer s.clientsMu.RUnlock()
	_, ok := s.clients[code]
	return ok
}

func (s *Server) onlineCount() int {
	s.clientsMu.RLock()
	defer s.clientsMu.RUnlock()
	return len(s.clients)
}

func (s *Server) sendJSON(code string, payload any) bool {
	data, err := json.Marshal(payload)
	if err != nil {
		return false
	}
	s.clientsMu.RLock()
	client := s.clients[code]
	s.clientsMu.RUnlock()
	if client == nil {
		return false
	}
	return client.enqueue(data)
}

func (s *Server) sendClientJSON(c *wsClient, payload any) bool {
	data, err := json.Marshal(payload)
	if err != nil {
		return false
	}
	return c.enqueue(data)
}

func (s *Server) sendClientJSONWait(c *wsClient, payload any) bool {
	data, err := json.Marshal(payload)
	if err != nil {
		return false
	}
	return c.enqueueWait(data, 5*time.Second)
}

func (s *Server) sendWSError(c *wsClient, code string, refID string) {
	payload := map[string]any{
		"type":  "error",
		"error": code,
		"ts":    time.Now().UnixMilli(),
	}
	if refID != "" {
		payload["ref"] = refID
	}
	s.sendClientJSON(c, payload)
}

func (s *Server) sendInitialState(c *wsClient) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Send presence snapshot for accepted contacts.
	contacts, err := s.store.ListContacts(ctx, c.code)
	if err == nil {
		snapshot := make([]map[string]any, 0, len(contacts))
		for _, ct := range contacts {
			snapshot = append(snapshot, map[string]any{
				"code":      ct.Code,
				"online":    s.isOnline(ct.Code),
				"last_seen": ct.LastSeen,
			})
		}
		s.sendClientJSONWait(c, map[string]any{
			"type":     "presence_snapshot",
			"contacts": snapshot,
			"ts":       time.Now().UnixMilli(),
		})
	}

	// 2. Deliver queued encrypted messages in chronological order.
	msgs, err := s.store.ListQueuedMessages(ctx, c.code)
	if err == nil {
		for _, m := range msgs {
			payload := map[string]any{
				"type":       "message_receive",
				"msg_id":     m.ID,
				"from":       m.SenderCode,
				"kind":       m.Kind,
				"ciphertext": m.Ciphertext,
				"ts":         m.CreatedAt,
			}
			if m.BlobID != "" {
				payload["blob_id"] = m.BlobID
			}
			s.sendClientJSONWait(c, payload)
		}
	}

	// 3. Deliver pending missed_call events in chronological order.
	missed, err := s.store.ListMissedCalls(ctx, c.code)
	if err == nil {
		for _, mc := range missed {
			s.sendClientJSONWait(c, map[string]any{
				"type":     "missed_call",
				"event_id": mc.ID,
				"call_id":  mc.CallID,
				"from":     mc.CallerCode,
				"reason":   mc.Reason,
				"ts":       mc.CreatedAt,
			})
		}
	}
}

func (s *Server) broadcastPresence(code string, online bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	contacts, err := s.store.ListContacts(ctx, code)
	if err != nil {
		return
	}
	payload := map[string]any{
		"type":   "presence",
		"code":   code,
		"online": online,
		"ts":     time.Now().UnixMilli(),
	}
	for _, ct := range contacts {
		s.sendJSON(ct.Code, payload)
	}
}

func (s *Server) writePump(c *wsClient) {
	ticker := time.NewTicker(s.cfg.WSPingInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.done:
			return
		case msg := <-c.send:
			_ = c.conn.SetWriteDeadline(time.Now().Add(s.cfg.WSWriteWait))
			if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				c.close()
				return
			}
		case <-ticker.C:
			_ = c.conn.SetWriteDeadline(time.Now().Add(s.cfg.WSWriteWait))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				c.close()
				return
			}
		}
	}
}

func (s *Server) readPump(c *wsClient) {
	_ = c.conn.SetReadDeadline(time.Now().Add(s.cfg.WSPongWait))
	c.conn.SetPongHandler(func(string) error {
		return c.conn.SetReadDeadline(time.Now().Add(s.cfg.WSPongWait))
	})

	for {
		_, raw, err := c.conn.ReadMessage()
		if err != nil {
			return
		}
		_ = c.conn.SetReadDeadline(time.Now().Add(s.cfg.WSPongWait))

		var msg wsInbound
		if err := json.Unmarshal(raw, &msg); err != nil {
			s.sendWSError(c, "invalid_json", "")
			continue
		}
		s.dispatchWSMessage(c, &msg)
	}
}

func (s *Server) dispatchWSMessage(c *wsClient, msg *wsInbound) {
	switch msg.Type {
	case "ping":
		s.sendClientJSON(c, map[string]any{
			"type": "pong",
			"ts":   time.Now().UnixMilli(),
		})
	case "message_send":
		s.handleMessageSend(c, msg)
	case "message_ack":
		s.handleMessageAck(c, msg)
	case "event_ack":
		s.handleEventAck(c, msg)
	case "call_invite":
		s.handleCallInvite(c, msg)
	case "call_ringing":
		s.handleCallSignal(c, msg, "ringing_ack")
	case "call_accept":
		s.handleCallAccept(c, msg)
	case "call_reject":
		s.handleCallTerminate(c, msg, "call_reject")
	case "call_busy":
		s.handleCallTerminate(c, msg, "call_busy")
	case "call_cancel":
		s.handleCallTerminate(c, msg, "call_cancel")
	case "call_end":
		s.handleCallTerminate(c, msg, "call_end")
	case "ice_candidate":
		s.handleICECandidate(c, msg)
	case "call:renegotiate":
		s.handleCallRenegotiate(c, msg)
	case "call:ice_restart":
		s.handleCallICERestart(c, msg)
	default:
		s.sendWSError(c, "unknown_message_type", msg.Type)
	}
}

func (s *Server) handleMessageSend(c *wsClient, msg *wsInbound) {
	refID := strings.TrimSpace(msg.ClientMsgID)
	toCode, err := auth.NormalizeAndValidateCode(msg.To)
	if err != nil {
		s.sendWSError(c, "invalid_recipient", refID)
		return
	}
	if toCode == c.code {
		s.sendWSError(c, "invalid_recipient", refID)
		return
	}

	kind := strings.ToLower(strings.TrimSpace(msg.Kind))
	if kind != "text" && kind != "file" && kind != "voice" {
		s.sendWSError(c, "invalid_kind", refID)
		return
	}

	if refID == "" || len(refID) > maxCallIDLength {
		s.sendWSError(c, "invalid_client_msg_id", refID)
		return
	}

	ciphertext := strings.TrimSpace(msg.Ciphertext)
	if ciphertext == "" || len(ciphertext) > s.cfg.MaxMessageBytes {
		s.sendWSError(c, "invalid_ciphertext_size", refID)
		return
	}
	if _, err := base64.StdEncoding.DecodeString(ciphertext); err != nil {
		s.sendWSError(c, "invalid_ciphertext_base64", refID)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ok, err := s.store.IsAcceptedContact(ctx, c.code, toCode)
	if err != nil {
		s.logger.Error("ws message contact check failed", "err", err)
		s.sendWSError(c, "internal_error", refID)
		return
	}
	if !ok {
		s.sendWSError(c, "not_an_accepted_contact", refID)
		return
	}

	blobID := strings.TrimSpace(msg.BlobID)
	if blobID != "" {
		if err := auth.ValidateUUID(blobID); err != nil {
			s.sendWSError(c, "invalid_blob_id", refID)
			return
		}
		meta, err := s.store.GetBlob(ctx, blobID)
		if err != nil || meta.SenderCode != c.code || meta.RecipientCode != toCode {
			s.sendWSError(c, "blob_not_authorized", refID)
			return
		}
	}

	stored, duplicate, err := s.store.QueueMessage(ctx, &store.QueuedMessage{
		ClientMsgID:   refID,
		SenderCode:    c.code,
		RecipientCode: toCode,
		Kind:          kind,
		Ciphertext:    ciphertext,
		BlobID:        blobID,
	})
	if err != nil {
		s.logger.Error("queue message failed", "err", err)
		s.sendWSError(c, "internal_error", refID)
		return
	}

	deliveredNow := false
	if !duplicate {
		receivePayload := map[string]any{
			"type":       "message_receive",
			"msg_id":     stored.ID,
			"from":       stored.SenderCode,
			"kind":       stored.Kind,
			"ciphertext": stored.Ciphertext,
			"ts":         stored.CreatedAt,
		}
		if stored.BlobID != "" {
			receivePayload["blob_id"] = stored.BlobID
		}
		deliveredNow = s.sendJSON(toCode, receivePayload)
	}

	s.sendClientJSON(c, map[string]any{
		"type":          "message_sent",
		"client_msg_id": stored.ClientMsgID,
		"msg_id":        stored.ID,
		"to":            toCode,
		"delivered_now": deliveredNow,
		"duplicate":     duplicate,
		"ts":            stored.CreatedAt,
	})
}

func (s *Server) handleMessageAck(c *wsClient, msg *wsInbound) {
	msgID := strings.TrimSpace(msg.MsgID)
	if err := auth.ValidateUUID(msgID); err != nil {
		s.sendWSError(c, "invalid_msg_id", msgID)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	senderCode, err := s.store.DeleteQueuedMessage(ctx, msgID, c.code)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return
		}
		s.logger.Error("delete queued message failed", "err", err)
		return
	}

	s.sendJSON(senderCode, map[string]any{
		"type":   "message_delivered",
		"msg_id": msgID,
		"by":     c.code,
		"ts":     time.Now().UnixMilli(),
	})
}

func (s *Server) handleEventAck(c *wsClient, msg *wsInbound) {
	eventID := strings.TrimSpace(msg.EventID)
	if err := auth.ValidateUUID(eventID); err != nil {
		s.sendWSError(c, "invalid_event_id", eventID)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := s.store.DeleteMissedCall(ctx, eventID, c.code); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.logger.Error("delete missed call failed", "err", err)
	}
}

func (s *Server) handleCallInvite(c *wsClient, msg *wsInbound) {
	callID := strings.TrimSpace(msg.CallID)
	if callID == "" || len(callID) > maxCallIDLength {
		s.sendWSError(c, "invalid_call_id", callID)
		return
	}

	toCode, err := auth.NormalizeAndValidateCode(msg.To)
	if err != nil || toCode == c.code {
		s.sendWSError(c, "invalid_recipient", callID)
		return
	}

	if msg.SDP == "" || len(msg.SDP) > s.cfg.MaxSDPBytes {
		s.sendWSError(c, "invalid_sdp", callID)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ok, err := s.store.IsAcceptedContact(ctx, c.code, toCode)
	if err != nil {
		s.logger.Error("call contact check failed", "err", err)
		s.sendWSError(c, "internal_error", callID)
		return
	}
	if !ok {
		s.sendWSError(c, "not_an_accepted_contact", callID)
		return
	}

	// If callee is offline, immediately notify caller and store a missed_call event for callee.
	if !s.isOnline(toCode) {
		s.recordAndNotifyMissedCall(callID, c.code, toCode, "offline", false)
		return
	}

	nowMs := time.Now().UnixMilli()
	s.callsMu.Lock()
	if _, exists := s.calls[callID]; exists {
		s.callsMu.Unlock()
		s.sendWSError(c, "duplicate_call_id", callID)
		return
	}
	for _, existing := range s.calls {
		if existing.caller == toCode || existing.callee == toCode {
			s.callsMu.Unlock()
			s.sendClientJSON(c, map[string]any{
				"type":    "call_busy",
				"call_id": callID,
				"from":    toCode,
				"ts":      nowMs,
			})
			return
		}
	}

	ac := &activeCall{
		callID:    callID,
		caller:    c.code,
		callee:    toCode,
		state:     "ringing",
		startedAt: nowMs,
	}
	ac.timer = time.AfterFunc(s.cfg.CallRingTimeout, func() {
		s.onCallRingTimeout(callID, ac)
	})
	s.calls[callID] = ac
	s.callsMu.Unlock()

	sent := s.sendJSON(toCode, map[string]any{
		"type":    "call_invite",
		"call_id": callID,
		"from":    c.code,
		"sdp":     msg.SDP,
		"ts":      nowMs,
	})
	if !sent {
		s.callsMu.Lock()
		if cur, ok := s.calls[callID]; ok && cur == ac {
			ac.timer.Stop()
			delete(s.calls, callID)
		}
		s.callsMu.Unlock()
		s.recordAndNotifyMissedCall(callID, c.code, toCode, "offline", false)
	}
}

func (s *Server) onCallRingTimeout(callID string, expected *activeCall) {
	s.callsMu.Lock()
	cur, ok := s.calls[callID]
	if !ok || cur != expected || cur.state != "ringing" {
		s.callsMu.Unlock()
		return
	}
	caller := cur.caller
	callee := cur.callee
	delete(s.calls, callID)
	s.callsMu.Unlock()

	s.recordAndNotifyMissedCall(callID, caller, callee, "no_answer", true)
}

func (s *Server) recordAndNotifyMissedCall(callID, caller, callee, reason string, notifyCalleeCancel bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	mc, err := s.store.CreateMissedCall(ctx, callID, caller, callee, reason)
	ts := time.Now().UnixMilli()
	if err != nil {
		s.logger.Error("create missed call failed", "err", err)
	} else {
		ts = mc.CreatedAt
	}

	s.sendJSON(caller, map[string]any{
		"type":    "call_missed",
		"call_id": callID,
		"to":      callee,
		"reason":  reason,
		"ts":      ts,
	})

	if notifyCalleeCancel {
		s.sendJSON(callee, map[string]any{
			"type":    "call_cancel",
			"call_id": callID,
			"from":    caller,
			"reason":  "timeout",
			"ts":      ts,
		})
	}

	if mc != nil {
		s.sendJSON(callee, map[string]any{
			"type":     "missed_call",
			"event_id": mc.ID,
			"call_id":  mc.CallID,
			"from":     mc.CallerCode,
			"reason":   mc.Reason,
			"ts":       mc.CreatedAt,
		})
	}
}

func (s *Server) handleCallSignal(c *wsClient, msg *wsInbound, _ string) {
	callID := strings.TrimSpace(msg.CallID)
	peer, ok := s.callPeer(callID, c.code)
	if !ok {
		return
	}
	s.sendJSON(peer, map[string]any{
		"type":    msg.Type,
		"call_id": callID,
		"from":    c.code,
		"ts":      time.Now().UnixMilli(),
	})
}

func (s *Server) handleCallAccept(c *wsClient, msg *wsInbound) {
	callID := strings.TrimSpace(msg.CallID)
	if msg.SDP == "" || len(msg.SDP) > s.cfg.MaxSDPBytes {
		s.sendWSError(c, "invalid_sdp", callID)
		return
	}

	s.callsMu.Lock()
	ac, ok := s.calls[callID]
	if !ok || ac.callee != c.code || ac.state != "ringing" {
		s.callsMu.Unlock()
		return
	}
	ac.state = "active"
	if ac.timer != nil {
		ac.timer.Stop()
		ac.timer = nil
	}
	caller := ac.caller
	s.callsMu.Unlock()

	s.sendJSON(caller, map[string]any{
		"type":    "call_accept",
		"call_id": callID,
		"from":    c.code,
		"sdp":     msg.SDP,
		"ts":      time.Now().UnixMilli(),
	})
}

func (s *Server) handleCallTerminate(c *wsClient, msg *wsInbound, eventType string) {
	callID := strings.TrimSpace(msg.CallID)
	reason := sanitizeReason(msg.Reason)

	s.callsMu.Lock()
	ac, ok := s.calls[callID]
	if !ok || (ac.caller != c.code && ac.callee != c.code) {
		s.callsMu.Unlock()
		return
	}
	if ac.timer != nil {
		ac.timer.Stop()
	}
	peer := ac.callee
	if c.code == ac.callee {
		peer = ac.caller
	}
	delete(s.calls, callID)
	s.callsMu.Unlock()

	payload := map[string]any{
		"type":    eventType,
		"call_id": callID,
		"from":    c.code,
		"ts":      time.Now().UnixMilli(),
	}
	if reason != "" {
		payload["reason"] = reason
	}
	s.sendJSON(peer, payload)
}

func (s *Server) handleICECandidate(c *wsClient, msg *wsInbound) {
	callID := strings.TrimSpace(msg.CallID)
	if len(msg.Candidate) == 0 || len(msg.Candidate) > maxCandidateSize {
		s.sendWSError(c, "invalid_ice_candidate", callID)
		return
	}
	peer, ok := s.callPeer(callID, c.code)
	if !ok {
		return
	}
	s.sendJSON(peer, map[string]any{
		"type":      "ice_candidate",
		"call_id":   callID,
		"from":      c.code,
		"candidate": msg.Candidate,
		"ts":        time.Now().UnixMilli(),
	})
}

func (s *Server) callPeer(callID, userCode string) (string, bool) {
	s.callsMu.Lock()
	defer s.callsMu.Unlock()
	ac, ok := s.calls[callID]
	if !ok {
		return "", false
	}
	if ac.caller == userCode {
		return ac.callee, true
	}
	if ac.callee == userCode {
		return ac.caller, true
	}
	return "", false
}

// activeCallPeer validates that callID exists, userCode is one of the two participants,
// and the call is currently in the "active" state (accepted).
func (s *Server) activeCallPeer(callID, userCode string) (peer string, errCode string) {
	s.callsMu.Lock()
	defer s.callsMu.Unlock()
	ac, ok := s.calls[callID]
	if !ok {
		return "", "call_not_found"
	}
	if ac.caller != userCode && ac.callee != userCode {
		return "", "not_call_participant"
	}
	if ac.state != "active" {
		return "", "call_not_active"
	}
	if ac.caller == userCode {
		return ac.callee, ""
	}
	return ac.caller, ""
}

func resolveCallID(msg *wsInbound) string {
	id := strings.TrimSpace(msg.CallIDCamel)
	if id == "" {
		id = strings.TrimSpace(msg.CallID)
	}
	return id
}

func resolveSDPType(msg *wsInbound) string {
	t := strings.ToLower(strings.TrimSpace(msg.SDPType))
	if t == "" {
		t = strings.ToLower(strings.TrimSpace(msg.SDPTypeSnake))
	}
	return t
}

// handleCallRenegotiate relays mid-call SDP offer/answer frames between active call participants
// without storing or logging the SDP payload.
func (s *Server) handleCallRenegotiate(c *wsClient, msg *wsInbound) {
	callID := resolveCallID(msg)
	if allowed, _ := s.callSignalLimiter.Allow(c.code); !allowed {
		s.sendWSError(c, "rate_limit_exceeded", callID)
		return
	}
	if callID == "" || len(callID) > maxCallIDLength {
		s.sendWSError(c, "invalid_call_id", callID)
		return
	}

	sdpType := resolveSDPType(msg)
	if sdpType != "offer" && sdpType != "answer" {
		s.sendWSError(c, "invalid_sdp_type", callID)
		return
	}
	if msg.SDP == "" || len(msg.SDP) > s.cfg.MaxSDPBytes {
		s.sendWSError(c, "invalid_sdp", callID)
		return
	}

	peer, errCode := s.activeCallPeer(callID, c.code)
	if errCode != "" {
		s.sendWSError(c, errCode, callID)
		return
	}

	// Never trust a client-supplied "from"; always stamp the authenticated sender code.
	s.sendJSON(peer, map[string]any{
		"type":    "call:renegotiate",
		"callId":  callID,
		"from":    c.code,
		"sdpType": sdpType,
		"sdp":     msg.SDP,
		"ts":      time.Now().UnixMilli(),
	})
}

// handleCallICERestart relays ICE-restart SDP frames between active call participants
// when a peer switches network (e.g. Wi-Fi to 4G/5G), without storing or logging SDP.
func (s *Server) handleCallICERestart(c *wsClient, msg *wsInbound) {
	callID := resolveCallID(msg)
	if allowed, _ := s.callSignalLimiter.Allow(c.code); !allowed {
		s.sendWSError(c, "rate_limit_exceeded", callID)
		return
	}
	if callID == "" || len(callID) > maxCallIDLength {
		s.sendWSError(c, "invalid_call_id", callID)
		return
	}
	if msg.SDP == "" || len(msg.SDP) > s.cfg.MaxSDPBytes {
		s.sendWSError(c, "invalid_sdp", callID)
		return
	}

	sdpType := resolveSDPType(msg)
	if sdpType != "" && sdpType != "offer" && sdpType != "answer" {
		s.sendWSError(c, "invalid_sdp_type", callID)
		return
	}

	peer, errCode := s.activeCallPeer(callID, c.code)
	if errCode != "" {
		s.sendWSError(c, errCode, callID)
		return
	}

	payload := map[string]any{
		"type":   "call:ice_restart",
		"callId": callID,
		"from":   c.code,
		"sdp":    msg.SDP,
		"ts":     time.Now().UnixMilli(),
	}
	if sdpType != "" {
		payload["sdpType"] = sdpType
	}
	s.sendJSON(peer, payload)
}

func (s *Server) handleDisconnectCalls(code string) {
	type endedCall struct {
		callID string
		caller string
		callee string
		state  string
	}
	var affected []endedCall

	s.callsMu.Lock()
	for id, ac := range s.calls {
		if ac.caller == code || ac.callee == code {
			if ac.timer != nil {
				ac.timer.Stop()
			}
			affected = append(affected, endedCall{
				callID: id,
				caller: ac.caller,
				callee: ac.callee,
				state:  ac.state,
			})
			delete(s.calls, id)
		}
	}
	s.callsMu.Unlock()

	nowMs := time.Now().UnixMilli()
	for _, ac := range affected {
		if ac.state == "ringing" {
			if ac.caller == code {
				s.sendJSON(ac.callee, map[string]any{
					"type":    "call_cancel",
					"call_id": ac.callID,
					"from":    ac.caller,
					"reason":  "caller_disconnected",
					"ts":      nowMs,
				})
			} else {
				s.recordAndNotifyMissedCall(ac.callID, ac.caller, ac.callee, "offline", false)
			}
		} else {
			peer := ac.callee
			if code == ac.callee {
				peer = ac.caller
			}
			s.sendJSON(peer, map[string]any{
				"type":    "call_end",
				"call_id": ac.callID,
				"from":    code,
				"reason":  "peer_disconnected",
				"ts":      nowMs,
			})
		}
	}
}

func sanitizeReason(r string) string {
	r = strings.TrimSpace(r)
	if len(r) > maxReasonLength {
		return r[:maxReasonLength]
	}
	return r
}
