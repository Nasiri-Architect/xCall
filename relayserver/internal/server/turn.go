// internal/server/turn.go
package server

import (
	"net/http"
	"time"

	"github.com/example/relayserver/internal/auth"
)

func (s *Server) handleTurnCredentials(w http.ResponseWriter, r *http.Request) {
	if s.cfg.TurnSecret == "" || len(s.cfg.TurnURLs) == 0 {
		writeError(w, http.StatusServiceUnavailable, "turn_not_configured")
		return
	}

	expiryUnix := time.Now().Unix() + int64(s.cfg.TurnTTLSeconds)
	username, password, err := auth.GenerateTurnCredentials(s.cfg.TurnSecret, expiryUnix)
	if err != nil {
		s.logger.Error("turn credential generation failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"username":   username,
		"password":   password,
		"ttl":        s.cfg.TurnTTLSeconds,
		"expires_at": expiryUnix * 1000,
		"urls":       s.cfg.TurnURLs,
	})
}
