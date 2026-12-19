// internal/server/status.go
package server

import (
	"net"
	"net/http"
	"runtime"
	"time"

	"github.com/example/relayserver/internal/config"
	"github.com/example/relayserver/internal/status"
)

type coturnStatus struct {
	Reachable bool  `json:"reachable"`
	LatencyMs int64 `json:"latency_ms"`
}

type memoryStatus struct {
	ProcessAllocBytes uint64  `json:"process_alloc_bytes"`
	ProcessSysBytes   uint64  `json:"process_sys_bytes"`
	SystemTotalBytes  uint64  `json:"system_total_bytes"`
	SystemUsedBytes   uint64  `json:"system_used_bytes"`
	SystemUsedPercent float64 `json:"system_used_percent"`
}

type diskStatus struct {
	TotalBytes  uint64  `json:"total_bytes"`
	UsedBytes   uint64  `json:"used_bytes"`
	FreeBytes   uint64  `json:"free_bytes"`
	UsedPercent float64 `json:"used_percent"`
}

type statusPayload struct {
	Status             string       `json:"status"`
	Version            string       `json:"version"`
	UptimeSeconds      int64        `json:"uptime_seconds"`
	RegisteredUsers    int64        `json:"registered_users"`
	OnlineUsers        int          `json:"online_users"`
	QueuedMessages     int64        `json:"queued_messages"`
	PendingMissedCalls int64        `json:"pending_missed_calls"`
	StoredBlobs        int64        `json:"stored_blobs"`
	StoredBlobBytes    int64        `json:"stored_blob_bytes"`
	Coturn             coturnStatus `json:"coturn"`
	Memory             memoryStatus `json:"memory"`
	Disk               diskStatus   `json:"disk"`
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

var allowedStatusFonts = map[string]struct{}{
	"vazirmatn-arabic-400-normal.woff2": {},
	"vazirmatn-arabic-700-normal.woff2": {},
	"vazirmatn-latin-400-normal.woff2":  {},
	"vazirmatn-latin-700-normal.woff2":  {},
}

func (s *Server) handleStatusPage(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(status.HTML)
}

func (s *Server) handleStatusFont(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	if _, ok := allowedStatusFonts[name]; !ok {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	data, err := status.Fonts.ReadFile("fonts/" + name)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	w.Header().Set("Content-Type", "font/woff2")
	w.Header().Set("Cache-Control", "private, max-age=604800")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleStatusJSON(w http.ResponseWriter, r *http.Request) {
	stats, err := s.store.GetStats(r.Context())
	if err != nil {
		s.logger.Error("status stats query failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	turn := s.probeCoturn()

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	sysTotal, sysUsed, sysPct := readSystemMemory()
	diskTotal, diskUsed, diskFree, diskPct := readDiskUsage(s.cfg.DataDir)

	overall := "ok"
	if !turn.Reachable {
		overall = "degraded"
	}

	payload := statusPayload{
		Status:             overall,
		Version:            config.Version,
		UptimeSeconds:      int64(time.Since(s.startedAt).Seconds()),
		RegisteredUsers:    stats.RegisteredUsers,
		OnlineUsers:        s.onlineCount(),
		QueuedMessages:     stats.QueuedMessages,
		PendingMissedCalls: stats.PendingMissed,
		StoredBlobs:        stats.StoredBlobs,
		StoredBlobBytes:    stats.StoredBlobBytes,
		Coturn:             turn,
		Memory: memoryStatus{
			ProcessAllocBytes: ms.Alloc,
			ProcessSysBytes:   ms.Sys,
			SystemTotalBytes:  sysTotal,
			SystemUsedBytes:   sysUsed,
			SystemUsedPercent: sysPct,
		},
		Disk: diskStatus{
			TotalBytes:  diskTotal,
			UsedBytes:   diskUsed,
			FreeBytes:   diskFree,
			UsedPercent: diskPct,
		},
	}

	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) probeCoturn() coturnStatus {
	if s.cfg.CoturnProbeAddr == "" {
		return coturnStatus{Reachable: false, LatencyMs: 0}
	}
	start := time.Now()
	conn, err := net.DialTimeout("tcp", s.cfg.CoturnProbeAddr, s.cfg.CoturnProbeTimeout)
	if err != nil {
		return coturnStatus{Reachable: false, LatencyMs: 0}
	}
	_ = conn.Close()
	return coturnStatus{
		Reachable: true,
		LatencyMs: time.Since(start).Milliseconds(),
	}
}
