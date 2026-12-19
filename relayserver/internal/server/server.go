// internal/server/server.go
package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/example/relayserver/internal/config"
	"github.com/example/relayserver/internal/ratelimit"
	"github.com/example/relayserver/internal/store"
)

// Server coordinates HTTP endpoints, WebSocket signaling/messaging, blob storage, and monitoring.
type Server struct {
	cfg            *config.Config
	store          *store.Store
	logger         *slog.Logger
	startedAt      time.Time
	regLimiter        *ratelimit.FixedWindow
	contactLimiter    *ratelimit.FixedWindow
	callSignalLimiter *ratelimit.FixedWindow

	clientsMu sync.RWMutex
	clients   map[string]*wsClient

	callsMu sync.Mutex
	calls   map[string]*activeCall

	bgCancel context.CancelFunc
	bgWG     sync.WaitGroup
}

// New constructs and initializes a Server instance.
func New(cfg *config.Config, st *store.Store, logger *slog.Logger) (*Server, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	if err := os.MkdirAll(cfg.BlobsDir, 0o700); err != nil {
		return nil, fmt.Errorf("create blobs dir: %w", err)
	}

	bgCtx, bgCancel := context.WithCancel(context.Background())
	s := &Server{
		cfg:            cfg,
		store:          st,
		logger:         logger,
		startedAt:      time.Now(),
		regLimiter:        ratelimit.NewFixedWindow(cfg.RegisterRatePerHour, time.Hour),
		contactLimiter:    ratelimit.NewFixedWindow(cfg.ContactReqRatePerHour, time.Hour),
		callSignalLimiter: ratelimit.NewFixedWindow(cfg.CallSignalRatePerMin, time.Minute),
		clients:        make(map[string]*wsClient),
		calls:          make(map[string]*activeCall),
		bgCancel:       bgCancel,
	}

	s.bgWG.Add(1)
	go s.cleanupLoop(bgCtx)

	return s, nil
}

// Handler returns the configured HTTP handler with all routes registered.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Public health check
	mux.HandleFunc("GET /health", s.handleHealth)

	// Embedded monitoring dashboard (Basic Auth protected)
	mux.HandleFunc("GET /status", s.requireStatusBasicAuth(s.handleStatusPage))
	mux.HandleFunc("GET /status.json", s.requireStatusBasicAuth(s.handleStatusJSON))
	mux.HandleFunc("GET /status/fonts/{file}", s.requireStatusBasicAuth(s.handleStatusFont))

	// Identity registration and key lookup
	mux.HandleFunc("POST /register", s.handleRegister)
	mux.HandleFunc("GET /users/{code}/keys", s.requireAuth(false, s.handleGetUserKeys))

	// Contacts management
	mux.HandleFunc("GET /contacts", s.requireAuth(false, s.handleListContacts))
	mux.HandleFunc("GET /contacts/requests", s.requireAuth(false, s.handleListContactRequests))
	mux.HandleFunc("POST /contacts/request", s.requireAuth(false, s.handleContactRequest))
	mux.HandleFunc("POST /contacts/accept", s.requireAuth(false, s.handleContactAccept))
	mux.HandleFunc("POST /contacts/reject", s.requireAuth(false, s.handleContactReject))
	mux.HandleFunc("DELETE /contacts/{code}", s.requireAuth(false, s.handleContactDelete))
	mux.HandleFunc("POST /contacts/block", s.requireAuth(false, s.handleContactBlock))
	mux.HandleFunc("DELETE /contacts/block/{code}", s.requireAuth(false, s.handleContactUnblock))
	mux.HandleFunc("GET /contacts/blocked", s.requireAuth(false, s.handleListBlocked))

	// Encrypted blob upload and download
	mux.HandleFunc("POST /blobs", s.requireAuth(false, s.handleUploadBlob))
	mux.HandleFunc("GET /blobs/{id}", s.requireAuth(false, s.handleDownloadBlob))

	// Ephemeral TURN credentials
	mux.HandleFunc("GET /turn-credentials", s.requireAuth(false, s.handleTurnCredentials))

	// Persistent WebSocket channel (Bearer header preferred; query param fallback supported)
	mux.HandleFunc("GET /ws", s.requireAuth(true, s.handleWS))

	return securityHeaders(mux)
}

// Shutdown stops background workers, cancels active ring timers, and closes active WebSocket connections.
func (s *Server) Shutdown() {
	s.bgCancel()
	s.bgWG.Wait()

	s.callsMu.Lock()
	for id, ac := range s.calls {
		if ac.timer != nil {
			ac.timer.Stop()
		}
		delete(s.calls, id)
	}
	s.callsMu.Unlock()

	s.clientsMu.Lock()
	conns := make([]*wsClient, 0, len(s.clients))
	for code, c := range s.clients {
		conns = append(conns, c)
		delete(s.clients, code)
	}
	s.clientsMu.Unlock()

	for _, c := range conns {
		c.close()
	}
}

func (s *Server) cleanupLoop(ctx context.Context) {
	defer s.bgWG.Done()
	ticker := time.NewTicker(s.cfg.CleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.regLimiter.Cleanup()
			s.contactLimiter.Cleanup()
			s.callSignalLimiter.Cleanup()
			s.cleanupExpiredBlobs(ctx)
		}
	}
}
