// internal/config/config.go
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Version is overridden at build time via -ldflags "-X github.com/example/relayserver/internal/config.Version=..."
var Version = "1.2.0"

// Config holds all runtime settings loaded from environment variables.
type Config struct {
	ListenAddr              string
	DataDir                 string
	DBPath                  string
	BlobsDir                string
	TrustProxy              bool
	RegisterRatePerHour     int
	ContactReqRatePerHour   int
	CallSignalRatePerMin    int
	MaxBlobSizeBytes        int64
	MaxTotalBlobBytes       int64
	MaxMessageBytes         int
	MaxSDPBytes             int
	BlobTTLDays             int
	CallRingTimeout         time.Duration
	CleanupInterval         time.Duration
	WSPingInterval          time.Duration
	WSPongWait              time.Duration
	WSWriteWait             time.Duration
	TurnSecret              string
	TurnTTLSeconds          int
	TurnURLs                []string
	CoturnProbeAddr         string
	CoturnProbeTimeout      time.Duration
	StatusUser              string
	StatusPass              string
	LogLevel                string
}

// Load reads configuration from environment variables with safe defaults for a 512MB RAM server.
func Load() (*Config, error) {
	dataDir := getEnv("DATA_DIR", "./data")
	dbPath := getEnv("DB_PATH", filepath.Join(dataDir, "relay.db"))
	blobsDir := getEnv("BLOBS_DIR", filepath.Join(dataDir, "blobs"))

	regRate, err := getEnvInt("REGISTER_RATE_LIMIT_PER_HOUR", 5)
	if err != nil || regRate < 1 {
		return nil, fmt.Errorf("invalid REGISTER_RATE_LIMIT_PER_HOUR")
	}

	contactRate, err := getEnvInt("CONTACT_REQ_RATE_LIMIT_PER_HOUR", 10)
	if err != nil || contactRate < 1 {
		return nil, fmt.Errorf("invalid CONTACT_REQ_RATE_LIMIT_PER_HOUR")
	}

	callSignalRate, err := getEnvInt("CALL_SIGNAL_RATE_LIMIT_PER_MIN", 20)
	if err != nil || callSignalRate < 1 {
		return nil, fmt.Errorf("invalid CALL_SIGNAL_RATE_LIMIT_PER_MIN")
	}

	maxBlobBytes, err := getEnvInt64("MAX_BLOB_SIZE_BYTES", 20*1024*1024)
	if err != nil || maxBlobBytes < 1024 {
		return nil, fmt.Errorf("invalid MAX_BLOB_SIZE_BYTES")
	}

	maxTotalBlobBytes, err := getEnvInt64("MAX_TOTAL_BLOB_BYTES", 512*1024*1024)
	if err != nil || maxTotalBlobBytes < maxBlobBytes {
		return nil, fmt.Errorf("invalid MAX_TOTAL_BLOB_BYTES (must be >= MAX_BLOB_SIZE_BYTES)")
	}

	maxMsgBytes, err := getEnvInt("MAX_MESSAGE_BYTES", 64*1024)
	if err != nil || maxMsgBytes < 1024 {
		return nil, fmt.Errorf("invalid MAX_MESSAGE_BYTES")
	}

	maxSDPBytes, err := getEnvInt("MAX_SDP_BYTES", 128*1024)
	if err != nil || maxSDPBytes < 16*1024 {
		return nil, fmt.Errorf("invalid MAX_SDP_BYTES")
	}

	blobTTLDays, err := getEnvInt("BLOB_TTL_DAYS", 30)
	if err != nil || blobTTLDays < 1 {
		return nil, fmt.Errorf("invalid BLOB_TTL_DAYS")
	}

	ringTimeoutSec, err := getEnvInt("CALL_RING_TIMEOUT_SEC", 30)
	if err != nil || ringTimeoutSec < 5 {
		return nil, fmt.Errorf("invalid CALL_RING_TIMEOUT_SEC")
	}

	turnTTL, err := getEnvInt("TURN_TTL_SECONDS", 3600)
	if err != nil || turnTTL < 60 {
		return nil, fmt.Errorf("invalid TURN_TTL_SECONDS")
	}

	probeTimeoutMs, err := getEnvInt("COTURN_PROBE_TIMEOUT_MS", 2000)
	if err != nil || probeTimeoutMs < 100 {
		return nil, fmt.Errorf("invalid COTURN_PROBE_TIMEOUT_MS")
	}

	turnURLsRaw := getEnv("TURN_URLS", "")
	var turnURLs []string
	if strings.TrimSpace(turnURLsRaw) != "" {
		for _, part := range strings.Split(turnURLsRaw, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed != "" {
				turnURLs = append(turnURLs, trimmed)
			}
		}
	}

	cfg := &Config{
		ListenAddr:            getEnv("LISTEN_ADDR", "127.0.0.1:8080"),
		DataDir:               dataDir,
		DBPath:                dbPath,
		BlobsDir:              blobsDir,
		TrustProxy:            getEnvBool("TRUST_PROXY", true),
		RegisterRatePerHour:   regRate,
		ContactReqRatePerHour: contactRate,
		CallSignalRatePerMin:  callSignalRate,
		MaxBlobSizeBytes:      maxBlobBytes,
		MaxTotalBlobBytes:     maxTotalBlobBytes,
		MaxMessageBytes:       maxMsgBytes,
		MaxSDPBytes:           maxSDPBytes,
		BlobTTLDays:           blobTTLDays,
		CallRingTimeout:       time.Duration(ringTimeoutSec) * time.Second,
		CleanupInterval:       15 * time.Minute,
		WSPingInterval:        25 * time.Second,
		WSPongWait:            60 * time.Second,
		WSWriteWait:           10 * time.Second,
		TurnSecret:            os.Getenv("TURN_SECRET"),
		TurnTTLSeconds:        turnTTL,
		TurnURLs:              turnURLs,
		CoturnProbeAddr:       getEnv("COTURN_PROBE_ADDR", "127.0.0.1:3478"),
		CoturnProbeTimeout:    time.Duration(probeTimeoutMs) * time.Millisecond,
		StatusUser:            os.Getenv("STATUS_USER"),
		StatusPass:            os.Getenv("STATUS_PASS"),
		LogLevel:              strings.ToLower(getEnv("LOG_LEVEL", "info")),
	}

	return cfg, nil
}

func getEnv(key, fallback string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	return v
}

func getEnvInt(key string, fallback int) (int, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback, nil
	}
	return strconv.Atoi(v)
}

func getEnvInt64(key string, fallback int64) (int64, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback, nil
	}
	return strconv.ParseInt(v, 10, 64)
}

func getEnvBool(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}
