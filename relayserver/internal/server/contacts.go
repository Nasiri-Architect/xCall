// internal/server/contacts.go
package server

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/example/relayserver/internal/auth"
	"github.com/example/relayserver/internal/store"
)

type registerRequest struct {
	Ed25519PublicKey string `json:"ed25519_public_key"`
	X25519PublicKey  string `json:"x25519_public_key"`
}

type registerResponse struct {
	Code             string `json:"code"`
	AuthToken        string `json:"auth_token"`
	Ed25519PublicKey string `json:"ed25519_public_key"`
	X25519PublicKey  string `json:"x25519_public_key"`
	CreatedAt        int64  `json:"created_at"`
}

type codeRequest struct {
	Code string `json:"code"`
}

type contactRequestPayload struct {
	Code       string  `json:"code"`
	SenderName *string `json:"sender_name"`
	SenderBio  *string `json:"sender_bio"`
}

type contactView struct {
	Code       string `json:"code"`
	Online     bool   `json:"online"`
	LastSeen   int64  `json:"last_seen"`
	AcceptedAt int64  `json:"accepted_at"`
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	allowed, retryAfter := s.regLimiter.Allow(ip)
	if !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeError(w, http.StatusTooManyRequests, "rate_limit_exceeded")
		return
	}

	var req registerRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json")
		return
	}

	edPub, err := auth.ValidatePublicKey(req.Ed25519PublicKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_ed25519_public_key")
		return
	}
	xPub, err := auth.ValidatePublicKey(req.X25519PublicKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_x25519_public_key")
		return
	}

	user, token, err := s.store.CreateUser(r.Context(), edPub, xPub)
	if err != nil {
		s.logger.Error("register failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	s.logger.Info("user registered")
	writeJSON(w, http.StatusCreated, registerResponse{
		Code:             user.Code,
		AuthToken:        token,
		Ed25519PublicKey: user.Ed25519PublicKey,
		X25519PublicKey:  user.X25519PublicKey,
		CreatedAt:        user.CreatedAt,
	})
}

func (s *Server) handleGetUserKeys(w http.ResponseWriter, r *http.Request) {
	me := currentUser(r)
	targetCode, err := auth.NormalizeAndValidateCode(r.PathValue("code"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_code")
		return
	}

	if targetCode != me.Code {
		ok, err := s.store.IsAcceptedContact(r.Context(), me.Code, targetCode)
		if err != nil {
			s.logger.Error("contact check failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error")
			return
		}
		if !ok {
			writeError(w, http.StatusForbidden, "not_an_accepted_contact")
			return
		}
	}

	target, err := s.store.GetUserByCode(r.Context(), targetCode)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found")
			return
		}
		s.logger.Error("get user keys failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"code":               target.Code,
		"ed25519_public_key": target.Ed25519PublicKey,
		"x25519_public_key":  target.X25519PublicKey,
		"created_at":         target.CreatedAt,
	})
}

func (s *Server) handleListContacts(w http.ResponseWriter, r *http.Request) {
	me := currentUser(r)
	entries, err := s.store.ListContacts(r.Context(), me.Code)
	if err != nil {
		s.logger.Error("list contacts failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	out := make([]contactView, 0, len(entries))
	for _, e := range entries {
		out = append(out, contactView{
			Code:       e.Code,
			Online:     s.isOnline(e.Code),
			LastSeen:   e.LastSeen,
			AcceptedAt: e.AcceptedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"contacts": out})
}

func (s *Server) handleListContactRequests(w http.ResponseWriter, r *http.Request) {
	me := currentUser(r)
	incoming, outgoing, err := s.store.ListContactRequests(r.Context(), me.Code)
	if err != nil {
		s.logger.Error("list contact requests failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"incoming": incoming,
		"outgoing": outgoing,
	})
}

func (s *Server) handleContactRequest(w http.ResponseWriter, r *http.Request) {
	me := currentUser(r)
	allowed, retryAfter := s.contactLimiter.Allow(me.Code)
	if !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeError(w, http.StatusTooManyRequests, "rate_limit_exceeded")
		return
	}

	var req contactRequestPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	targetCode, err := auth.NormalizeAndValidateCode(req.Code)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_code")
		return
	}
	if targetCode == me.Code {
		writeError(w, http.StatusBadRequest, "cannot_add_self")
		return
	}

	senderName := store.SanitizeOptionalText(req.SenderName, store.MaxSenderNameRunes)
	senderBio := store.SanitizeOptionalText(req.SenderBio, store.MaxSenderBioRunes)

	created, err := s.store.CreateContactRequest(r.Context(), me.Code, targetCode, senderName, senderBio)
	if err != nil {
		if errors.Is(err, store.ErrAlreadyContacts) {
			writeJSON(w, http.StatusOK, map[string]string{"status": "already_contacts"})
			return
		}
		s.logger.Error("create contact request failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	if created {
		s.sendJSON(targetCode, map[string]any{
			"type":        "contact_request",
			"from":        me.Code,
			"ts":          time.Now().UnixMilli(),
			"sender_name": senderName,
			"sender_bio":  senderBio,
		})
	}

	// Uniform 202 response avoids leaking whether the target code exists or has blocked the caller.
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "submitted"})
}

func (s *Server) handleContactAccept(w http.ResponseWriter, r *http.Request) {
	me := currentUser(r)
	var req codeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	requesterCode, err := auth.NormalizeAndValidateCode(req.Code)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_code")
		return
	}

	if err := s.store.AcceptContactRequest(r.Context(), me.Code, requesterCode); err != nil {
		switch {
		case errors.Is(err, store.ErrRequestNotFound):
			writeError(w, http.StatusNotFound, "request_not_found")
		case errors.Is(err, store.ErrBlocked):
			writeError(w, http.StatusForbidden, "blocked")
		default:
			s.logger.Error("accept contact request failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error")
		}
		return
	}

	nowMs := time.Now().UnixMilli()
	s.sendJSON(requesterCode, map[string]any{
		"type":   "contact_accepted",
		"code":   me.Code,
		"online": s.isOnline(me.Code),
		"ts":     nowMs,
	})
	s.sendJSON(me.Code, map[string]any{
		"type":   "presence",
		"code":   requesterCode,
		"online": s.isOnline(requesterCode),
		"ts":     nowMs,
	})

	writeJSON(w, http.StatusOK, map[string]string{"status": "accepted"})
}

func (s *Server) handleContactReject(w http.ResponseWriter, r *http.Request) {
	me := currentUser(r)
	var req codeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	otherCode, err := auth.NormalizeAndValidateCode(req.Code)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_code")
		return
	}

	if err := s.store.RejectContactRequest(r.Context(), me.Code, otherCode); err != nil {
		if errors.Is(err, store.ErrRequestNotFound) {
			writeError(w, http.StatusNotFound, "request_not_found")
			return
		}
		s.logger.Error("reject contact request failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "rejected"})
}

func (s *Server) handleContactDelete(w http.ResponseWriter, r *http.Request) {
	me := currentUser(r)
	otherCode, err := auth.NormalizeAndValidateCode(r.PathValue("code"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_code")
		return
	}

	if err := s.store.DeleteContact(r.Context(), me.Code, otherCode); err != nil {
		s.logger.Error("delete contact failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleContactBlock(w http.ResponseWriter, r *http.Request) {
	me := currentUser(r)
	var req codeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	targetCode, err := auth.NormalizeAndValidateCode(req.Code)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_code")
		return
	}
	if targetCode == me.Code {
		writeError(w, http.StatusBadRequest, "cannot_block_self")
		return
	}

	if err := s.store.BlockUser(r.Context(), me.Code, targetCode); err != nil {
		s.logger.Error("block user failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "blocked"})
}

func (s *Server) handleContactUnblock(w http.ResponseWriter, r *http.Request) {
	me := currentUser(r)
	targetCode, err := auth.NormalizeAndValidateCode(r.PathValue("code"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_code")
		return
	}

	if err := s.store.UnblockUser(r.Context(), me.Code, targetCode); err != nil {
		s.logger.Error("unblock user failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "unblocked"})
}

func (s *Server) handleListBlocked(w http.ResponseWriter, r *http.Request) {
	me := currentUser(r)
	entries, err := s.store.ListBlocked(r.Context(), me.Code)
	if err != nil {
		s.logger.Error("list blocked failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"blocked": entries})
}
