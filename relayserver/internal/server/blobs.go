// internal/server/blobs.go
package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/example/relayserver/internal/auth"
	"github.com/example/relayserver/internal/store"
)

func (s *Server) blobFilePath(id string) (string, error) {
	if err := auth.ValidateUUID(id); err != nil {
		return "", err
	}
	baseDir, err := filepath.Abs(s.cfg.BlobsDir)
	if err != nil {
		return "", err
	}
	target := filepath.Join(baseDir, id+".blob")
	resolved, err := filepath.Abs(target)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(resolved, baseDir+string(os.PathSeparator)) {
		return "", errors.New("path escapes blobs directory")
	}
	return resolved, nil
}

func (s *Server) handleUploadBlob(w http.ResponseWriter, r *http.Request) {
	me := currentUser(r)

	recipientCode, err := auth.NormalizeAndValidateCode(r.Header.Get("X-Recipient"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_recipient")
		return
	}
	if recipientCode == me.Code {
		writeError(w, http.StatusBadRequest, "invalid_recipient")
		return
	}

	kind := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Blob-Kind")))
	if kind == "" {
		kind = "file"
	}
	if kind != "file" && kind != "voice" {
		writeError(w, http.StatusBadRequest, "invalid_blob_kind")
		return
	}

	ok, err := s.store.IsAcceptedContact(r.Context(), me.Code, recipientCode)
	if err != nil {
		s.logger.Error("blob contact check failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if !ok {
		writeError(w, http.StatusForbidden, "not_an_accepted_contact")
		return
	}

	usedBytes, err := s.store.TotalBlobBytes(r.Context())
	if err != nil {
		s.logger.Error("blob quota check failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if usedBytes >= s.cfg.MaxTotalBlobBytes {
		writeError(w, http.StatusInsufficientStorage, "storage_quota_exceeded")
		return
	}

	blobID, err := auth.GenerateUUIDv4()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	finalPath, err := s.blobFilePath(blobID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	tmpFile, err := os.CreateTemp(s.cfg.BlobsDir, "upload-*.tmp")
	if err != nil {
		s.logger.Error("create temp blob failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	tmpPath := tmpFile.Name()
	keepTmp := false
	defer func() {
		_ = tmpFile.Close()
		if !keepTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxBlobSizeBytes)
	written, err := io.Copy(tmpFile, r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "blob_too_large")
			return
		}
		s.logger.Error("stream blob failed", "err", err)
		writeError(w, http.StatusBadRequest, "upload_failed")
		return
	}
	if written <= 0 {
		writeError(w, http.StatusBadRequest, "empty_blob")
		return
	}
	if usedBytes+written > s.cfg.MaxTotalBlobBytes {
		writeError(w, http.StatusInsufficientStorage, "storage_quota_exceeded")
		return
	}
	if err := tmpFile.Close(); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		s.logger.Error("finalize blob failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	keepTmp = true

	now := time.Now()
	meta := &store.BlobMeta{
		ID:            blobID,
		SenderCode:    me.Code,
		RecipientCode: recipientCode,
		Kind:          kind,
		SizeBytes:     written,
		CreatedAt:     now.UnixMilli(),
		ExpiresAt:     now.Add(time.Duration(s.cfg.BlobTTLDays) * 24 * time.Hour).UnixMilli(),
	}
	if err := s.store.CreateBlob(r.Context(), meta); err != nil {
		_ = os.Remove(finalPath)
		s.logger.Error("save blob metadata failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"blob_id":    meta.ID,
		"kind":       meta.Kind,
		"size_bytes": meta.SizeBytes,
		"expires_at": meta.ExpiresAt,
	})
}

func (s *Server) handleDownloadBlob(w http.ResponseWriter, r *http.Request) {
	me := currentUser(r)
	blobID := strings.TrimSpace(r.PathValue("id"))
	filePath, err := s.blobFilePath(blobID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_blob_id")
		return
	}

	meta, err := s.store.GetBlob(r.Context(), blobID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found")
			return
		}
		s.logger.Error("get blob meta failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}

	if meta.RecipientCode != me.Code {
		writeError(w, http.StatusForbidden, "forbidden")
		return
	}

	if time.Now().UnixMilli() >= meta.ExpiresAt {
		_ = s.store.DeleteBlob(r.Context(), blobID)
		_ = os.Remove(filePath)
		writeError(w, http.StatusNotFound, "blob_expired")
		return
	}

	f, err := os.Open(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			_ = s.store.DeleteBlob(r.Context(), blobID)
			writeError(w, http.StatusNotFound, "not_found")
			return
		}
		s.logger.Error("open blob failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	defer f.Close()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="blob.bin"`)
	w.Header().Set("Content-Length", strconv.FormatInt(meta.SizeBytes, 10))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Blob-Kind", meta.Kind)
	w.Header().Set("X-Blob-Sender", meta.SenderCode)
	w.WriteHeader(http.StatusOK)

	copied, copyErr := io.Copy(w, f)
	_ = f.Close()

	// Remove the blob only once the full encrypted payload has been written cleanly.
	if copyErr == nil && copied == meta.SizeBytes {
		_ = s.store.DeleteBlob(context.Background(), blobID)
		_ = os.Remove(filePath)
	}
}

func (s *Server) cleanupExpiredBlobs(ctx context.Context) {
	ids, err := s.store.PopExpiredBlobs(ctx, time.Now().UnixMilli())
	if err != nil {
		s.logger.Error("cleanup expired blobs failed", "err", err)
		return
	}
	for _, id := range ids {
		if path, err := s.blobFilePath(id); err == nil {
			_ = os.Remove(path)
		}
	}

	// Clean up stale temp files left behind by interrupted uploads or crashes.
	entries, err := os.ReadDir(s.cfg.BlobsDir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-1 * time.Hour)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), "upload-") || !strings.HasSuffix(entry.Name(), ".tmp") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(s.cfg.BlobsDir, entry.Name()))
		}
	}
}
