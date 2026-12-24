// internal/store/store.go
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/example/relayserver/internal/auth"
	_ "modernc.org/sqlite"
)

var (
	ErrNotFound         = errors.New("not found")
	ErrAlreadyContacts  = errors.New("already contacts")
	ErrRequestNotFound  = errors.New("contact request not found")
	ErrBlocked          = errors.New("user is blocked")
	ErrNotAuthorized    = errors.New("not authorized")
	ErrDuplicateMessage = errors.New("duplicate message")
)

// User represents a registered identity record without plaintext tokens.
type User struct {
	Code             string `json:"code"`
	TokenHash        string `json:"-"`
	Ed25519PublicKey string `json:"ed25519_public_key"`
	X25519PublicKey  string `json:"x25519_public_key"`
	CreatedAt        int64  `json:"created_at"`
	LastSeen         int64  `json:"last_seen"`
}

// ContactEntry represents an accepted contact.
type ContactEntry struct {
	Code       string `json:"code"`
	AcceptedAt int64  `json:"accepted_at"`
	LastSeen   int64  `json:"last_seen"`
}

// ContactRequestEntry represents a pending request with optional sender profile metadata.
type ContactRequestEntry struct {
	Code       string  `json:"code"`
	CreatedAt  int64   `json:"created_at"`
	SenderName *string `json:"sender_name"`
	SenderBio  *string `json:"sender_bio"`
}

// BlockedEntry represents a blocked user code.
type BlockedEntry struct {
	Code      string `json:"code"`
	CreatedAt int64  `json:"created_at"`
}

const (
	MaxSenderNameRunes = 120
	MaxSenderBioRunes  = 200
)

// SanitizeOptionalText trims outer whitespace, converts empty strings to nil,
// and truncates safely on UTF-8 rune boundaries to at most maxRunes characters.
func SanitizeOptionalText(raw *string, maxRunes int) *string {
	if raw == nil {
		return nil
	}
	trimmed := strings.TrimSpace(*raw)
	if trimmed == "" {
		return nil
	}
	if utf8.RuneCountInString(trimmed) > maxRunes {
		runes := []rune(trimmed)
		trimmed = strings.TrimSpace(string(runes[:maxRunes]))
		if trimmed == "" {
			return nil
		}
	}
	return &trimmed
}

// QueuedMessage stores an opaque encrypted payload until recipient ack.
type QueuedMessage struct {
	ID            string `json:"msg_id"`
	ClientMsgID   string `json:"client_msg_id"`
	SenderCode    string `json:"from"`
	RecipientCode string `json:"to"`
	Kind          string `json:"kind"`
	Ciphertext    string `json:"ciphertext"`
	BlobID        string `json:"blob_id,omitempty"`
	CreatedAt     int64  `json:"ts"`
}

// MissedCall stores an undelivered missed call notification.
type MissedCall struct {
	ID         string `json:"event_id"`
	CallID     string `json:"call_id"`
	CallerCode string `json:"from"`
	CalleeCode string `json:"to"`
	Reason     string `json:"reason"`
	CreatedAt  int64  `json:"ts"`
}

// BlobMeta stores metadata for an encrypted file/voice blob kept on disk.
type BlobMeta struct {
	ID            string `json:"blob_id"`
	SenderCode    string `json:"sender_code"`
	RecipientCode string `json:"recipient_code"`
	Kind          string `json:"kind"`
	SizeBytes     int64  `json:"size_bytes"`
	CreatedAt     int64  `json:"created_at"`
	ExpiresAt     int64  `json:"expires_at"`
}

// Stats holds strictly aggregate counts with zero user identifiers or content.
type Stats struct {
	RegisteredUsers int64 `json:"registered_users"`
	QueuedMessages  int64 `json:"queued_messages"`
	PendingMissed   int64 `json:"pending_missed_calls"`
	StoredBlobs     int64 `json:"stored_blobs"`
	StoredBlobBytes int64 `json:"stored_blob_bytes"`
}

// Store wraps SQLite persistence using pure-Go modernc.org/sqlite.
type Store struct {
	db *sql.DB
}

// Open initializes the SQLite database with WAL mode and low-memory pragmas.
func Open(dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("create db directory: %w", err)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	// Single open connection serializes writes cleanly and keeps memory footprint minimal on 512MB VPS.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	pragmas := []string{
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA foreign_keys = ON;",
		"PRAGMA temp_store = MEMORY;",
		"PRAGMA cache_size = -8000;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply pragma %q: %w", p, err)
		}
	}

	s := &Store{db: db}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate database: %w", err)
	}
	return s, nil
}

// Close closes the underlying database connection.
func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate(ctx context.Context) error {
	const schema = `
CREATE TABLE IF NOT EXISTS users (
	code TEXT PRIMARY KEY,
	token_hash TEXT NOT NULL UNIQUE,
	ed25519_pub TEXT NOT NULL,
	x25519_pub TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	last_seen INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS contact_requests (
	requester_code TEXT NOT NULL,
	target_code TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	sender_name TEXT NULL,
	sender_bio TEXT NULL,
	PRIMARY KEY (requester_code, target_code),
	FOREIGN KEY (requester_code) REFERENCES users(code) ON DELETE CASCADE,
	FOREIGN KEY (target_code) REFERENCES users(code) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_contact_requests_target
	ON contact_requests(target_code);

CREATE TABLE IF NOT EXISTS contacts (
	user_low TEXT NOT NULL,
	user_high TEXT NOT NULL,
	accepted_at INTEGER NOT NULL,
	PRIMARY KEY (user_low, user_high),
	FOREIGN KEY (user_low) REFERENCES users(code) ON DELETE CASCADE,
	FOREIGN KEY (user_high) REFERENCES users(code) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_contacts_high ON contacts(user_high);

CREATE TABLE IF NOT EXISTS blocks (
	blocker_code TEXT NOT NULL,
	blocked_code TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	PRIMARY KEY (blocker_code, blocked_code),
	FOREIGN KEY (blocker_code) REFERENCES users(code) ON DELETE CASCADE,
	FOREIGN KEY (blocked_code) REFERENCES users(code) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_blocks_blocked ON blocks(blocked_code);

CREATE TABLE IF NOT EXISTS queued_messages (
	id TEXT PRIMARY KEY,
	client_msg_id TEXT NOT NULL,
	sender_code TEXT NOT NULL,
	recipient_code TEXT NOT NULL,
	kind TEXT NOT NULL,
	ciphertext TEXT NOT NULL,
	blob_id TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	UNIQUE(sender_code, client_msg_id),
	FOREIGN KEY (sender_code) REFERENCES users(code) ON DELETE CASCADE,
	FOREIGN KEY (recipient_code) REFERENCES users(code) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_queued_messages_recipient
	ON queued_messages(recipient_code, created_at);

CREATE TABLE IF NOT EXISTS missed_calls (
	id TEXT PRIMARY KEY,
	call_id TEXT NOT NULL,
	caller_code TEXT NOT NULL,
	callee_code TEXT NOT NULL,
	reason TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	FOREIGN KEY (caller_code) REFERENCES users(code) ON DELETE CASCADE,
	FOREIGN KEY (callee_code) REFERENCES users(code) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_missed_calls_callee
	ON missed_calls(callee_code, created_at);

CREATE TABLE IF NOT EXISTS blobs (
	id TEXT PRIMARY KEY,
	sender_code TEXT NOT NULL,
	recipient_code TEXT NOT NULL,
	kind TEXT NOT NULL,
	size_bytes INTEGER NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL,
	FOREIGN KEY (sender_code) REFERENCES users(code) ON DELETE CASCADE,
	FOREIGN KEY (recipient_code) REFERENCES users(code) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_blobs_expires ON blobs(expires_at);
CREATE INDEX IF NOT EXISTS idx_blobs_recipient ON blobs(recipient_code);
`
	if _, err := s.db.ExecContext(ctx, schema); err != nil {
		return err
	}
	return s.migrateContactRequestColumns(ctx)
}

func (s *Store) migrateContactRequestColumns(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `PRAGMA table_info(contact_requests)`)
	if err != nil {
		return err
	}
	cols := make(map[string]bool)
	for rows.Next() {
		var (
			cid        int
			name       string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultVal, &pk); err != nil {
			_ = rows.Close()
			return err
		}
		cols[strings.ToLower(name)] = true
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}

	if !cols["sender_name"] {
		if _, err := s.db.ExecContext(ctx, `ALTER TABLE contact_requests ADD COLUMN sender_name TEXT NULL`); err != nil {
			return fmt.Errorf("add contact_requests.sender_name: %w", err)
		}
	}
	if !cols["sender_bio"] {
		if _, err := s.db.ExecContext(ctx, `ALTER TABLE contact_requests ADD COLUMN sender_bio TEXT NULL`); err != nil {
			return fmt.Errorf("add contact_requests.sender_bio: %w", err)
		}
	}
	return nil
}

func orderPair(a, b string) (string, string) {
	if a < b {
		return a, b
	}
	return b, a
}

// CreateUser registers a new user with a unique 6-char canonical code and stores only the SHA-256 hash of auth_token.
func (s *Store) CreateUser(ctx context.Context, edPub, xPub string) (user *User, plainToken string, err error) {
	plainToken, tokenHash, err := auth.GenerateToken()
	if err != nil {
		return nil, "", err
	}
	nowMs := time.Now().UnixMilli()

	for attempt := 0; attempt < 32; attempt++ {
		code, err := auth.GenerateUserCode()
		if err != nil {
			return nil, "", err
		}
		_, err = s.db.ExecContext(ctx,
			`INSERT INTO users (code, token_hash, ed25519_pub, x25519_pub, created_at, last_seen)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			code, tokenHash, edPub, xPub, nowMs, nowMs,
		)
		if err == nil {
			return &User{
				Code:             code,
				TokenHash:        tokenHash,
				Ed25519PublicKey: edPub,
				X25519PublicKey:  xPub,
				CreatedAt:        nowMs,
				LastSeen:         nowMs,
			}, plainToken, nil
		}
		// Retry on rare code collision; abort on any other error.
		var existing string
		chkErr := s.db.QueryRowContext(ctx, `SELECT code FROM users WHERE code = ?`, code).Scan(&existing)
		if chkErr != nil {
			return nil, "", err
		}
	}
	return nil, "", errors.New("failed to allocate unique user code")
}

// GetUserByToken looks up a user using the SHA-256 hash of the supplied bearer token
// and confirms the digest in constant time.
func (s *Store) GetUserByToken(ctx context.Context, plainToken string) (*User, error) {
	if plainToken == "" {
		return nil, ErrNotFound
	}
	hash := auth.HashToken(plainToken)
	var u User
	err := s.db.QueryRowContext(ctx,
		`SELECT code, token_hash, ed25519_pub, x25519_pub, created_at, last_seen
		 FROM users WHERE token_hash = ?`, hash,
	).Scan(&u.Code, &u.TokenHash, &u.Ed25519PublicKey, &u.X25519PublicKey, &u.CreatedAt, &u.LastSeen)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if !auth.EqualConstantTime(u.TokenHash, hash) {
		return nil, ErrNotFound
	}
	return &u, nil
}

// GetUserByCode fetches a user record by canonical user code (6-char or legacy 5-char).
func (s *Store) GetUserByCode(ctx context.Context, code string) (*User, error) {
	var u User
	err := s.db.QueryRowContext(ctx,
		`SELECT code, token_hash, ed25519_pub, x25519_pub, created_at, last_seen
		 FROM users WHERE code = ?`, code,
	).Scan(&u.Code, &u.TokenHash, &u.Ed25519PublicKey, &u.X25519PublicKey, &u.CreatedAt, &u.LastSeen)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// UpdateLastSeen records the user's latest activity timestamp in Unix milliseconds.
func (s *Store) UpdateLastSeen(ctx context.Context, code string, tsMs int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET last_seen = ? WHERE code = ?`, tsMs, code)
	return err
}

// IsBlockedEitherWay returns true if either user has blocked the other.
func (s *Store) IsBlockedEitherWay(ctx context.Context, a, b string) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM blocks
		 WHERE (blocker_code = ? AND blocked_code = ?)
		    OR (blocker_code = ? AND blocked_code = ?)
		 LIMIT 1`, a, b, b, a,
	).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// IsAcceptedContact returns true only when a and b have an accepted contact relationship and neither blocked the other.
func (s *Store) IsAcceptedContact(ctx context.Context, a, b string) (bool, error) {
	blocked, err := s.IsBlockedEitherWay(ctx, a, b)
	if err != nil || blocked {
		return false, err
	}
	low, high := orderPair(a, b)
	var one int
	err = s.db.QueryRowContext(ctx,
		`SELECT 1 FROM contacts WHERE user_low = ? AND user_high = ? LIMIT 1`, low, high,
	).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// CreateContactRequest creates a pending contact request from requester to target with optional
// recipient-scoped sender profile metadata (senderName, senderBio).
// Returns (created=true, nil) if a new request was inserted, (false, ErrAlreadyContacts) if already accepted,
// or (false, nil) silently if target does not exist, already has a pending request, or blocked requester (anti-enumeration).
func (s *Store) CreateContactRequest(ctx context.Context, requester, target string, senderName, senderBio *string) (created bool, err error) {
	if requester == target {
		return false, nil
	}

	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM users WHERE code = ?`, target).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}

	blocked, err := s.IsBlockedEitherWay(ctx, requester, target)
	if err != nil {
		return false, err
	}
	if blocked {
		return false, nil
	}

	low, high := orderPair(requester, target)
	var already int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM contacts WHERE user_low = ? AND user_high = ?`, low, high).Scan(&already); err == nil {
		return false, ErrAlreadyContacts
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}

	nameVal := nullStringPtr(SanitizeOptionalText(senderName, MaxSenderNameRunes))
	bioVal := nullStringPtr(SanitizeOptionalText(senderBio, MaxSenderBioRunes))

	nowMs := time.Now().UnixMilli()
	res, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO contact_requests (requester_code, target_code, created_at, sender_name, sender_bio)
		 VALUES (?, ?, ?, ?, ?)`, requester, target, nowMs, nameVal, bioVal,
	)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

func nullStringPtr(s *string) sql.NullString {
	if s == nil {
		return sql.NullString{Valid: false}
	}
	return sql.NullString{String: *s, Valid: true}
}

func ptrFromNullString(ns sql.NullString) *string {
	if !ns.Valid {
		return nil
	}
	v := ns.String
	return &v
}

// AcceptContactRequest accepts a pending request sent by requester to target.
func (s *Store) AcceptContactRequest(ctx context.Context, target, requester string) error {
	blocked, err := s.IsBlockedEitherWay(ctx, target, requester)
	if err != nil {
		return err
	}
	if blocked {
		return ErrBlocked
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx,
		`DELETE FROM contact_requests WHERE requester_code = ? AND target_code = ?`,
		requester, target,
	)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrRequestNotFound
	}

	// Clean up any reverse pending request between the same pair.
	_, _ = tx.ExecContext(ctx,
		`DELETE FROM contact_requests WHERE requester_code = ? AND target_code = ?`,
		target, requester,
	)

	low, high := orderPair(target, requester)
	nowMs := time.Now().UnixMilli()
	if _, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO contacts (user_low, user_high, accepted_at) VALUES (?, ?, ?)`,
		low, high, nowMs,
	); err != nil {
		return err
	}

	return tx.Commit()
}

// RejectContactRequest deletes a pending contact request in either direction involving caller.
func (s *Store) RejectContactRequest(ctx context.Context, caller, other string) error {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM contact_requests
		 WHERE (requester_code = ? AND target_code = ?)
		    OR (requester_code = ? AND target_code = ?)`,
		other, caller, caller, other,
	)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrRequestNotFound
	}
	return nil
}

// DeleteContact removes an accepted contact relationship and any pending requests between a and b.
func (s *Store) DeleteContact(ctx context.Context, a, b string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	low, high := orderPair(a, b)
	if _, err := tx.ExecContext(ctx, `DELETE FROM contacts WHERE user_low = ? AND user_high = ?`, low, high); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM contact_requests
		 WHERE (requester_code = ? AND target_code = ?)
		    OR (requester_code = ? AND target_code = ?)`,
		a, b, b, a,
	); err != nil {
		return err
	}
	return tx.Commit()
}

// BlockUser blocks target on behalf of blocker and removes any existing contact or pending request.
func (s *Store) BlockUser(ctx context.Context, blocker, blocked string) error {
	if blocker == blocked {
		return errors.New("cannot block self")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// Ensure target user exists; silently ignore if missing to prevent enumeration.
	var one int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM users WHERE code = ?`, blocked).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}

	nowMs := time.Now().UnixMilli()
	if _, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO blocks (blocker_code, blocked_code, created_at) VALUES (?, ?, ?)`,
		blocker, blocked, nowMs,
	); err != nil {
		return err
	}

	low, high := orderPair(blocker, blocked)
	if _, err := tx.ExecContext(ctx, `DELETE FROM contacts WHERE user_low = ? AND user_high = ?`, low, high); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM contact_requests
		 WHERE (requester_code = ? AND target_code = ?)
		    OR (requester_code = ? AND target_code = ?)`,
		blocker, blocked, blocked, blocker,
	); err != nil {
		return err
	}

	return tx.Commit()
}

// UnblockUser removes a block entry created by blocker.
func (s *Store) UnblockUser(ctx context.Context, blocker, blocked string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM blocks WHERE blocker_code = ? AND blocked_code = ?`,
		blocker, blocked,
	)
	return err
}

// ListBlocked returns codes blocked by caller.
func (s *Store) ListBlocked(ctx context.Context, blocker string) ([]BlockedEntry, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT blocked_code, created_at FROM blocks WHERE blocker_code = ? ORDER BY created_at DESC`,
		blocker,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]BlockedEntry, 0)
	for rows.Next() {
		var e BlockedEntry
		if err := rows.Scan(&e.Code, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListContacts returns all accepted contacts for caller (excluding any blocked pairs).
func (s *Store) ListContacts(ctx context.Context, caller string) ([]ContactEntry, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT
			CASE WHEN c.user_low = ? THEN c.user_high ELSE c.user_low END AS peer,
			c.accepted_at,
			u.last_seen
		 FROM contacts c
		 JOIN users u ON u.code = (CASE WHEN c.user_low = ? THEN c.user_high ELSE c.user_low END)
		 WHERE (c.user_low = ? OR c.user_high = ?)
		   AND NOT EXISTS (
			SELECT 1 FROM blocks b
			WHERE (b.blocker_code = ? AND b.blocked_code = u.code)
			   OR (b.blocker_code = u.code AND b.blocked_code = ?)
		   )
		 ORDER BY c.accepted_at DESC`,
		caller, caller, caller, caller, caller, caller,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]ContactEntry, 0)
	for rows.Next() {
		var e ContactEntry
		if err := rows.Scan(&e.Code, &e.AcceptedAt, &e.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListContactRequests returns incoming and outgoing pending requests for caller.
func (s *Store) ListContactRequests(ctx context.Context, caller string) (incoming, outgoing []ContactRequestEntry, err error) {
	incoming = make([]ContactRequestEntry, 0)
	outgoing = make([]ContactRequestEntry, 0)

	inRows, err := s.db.QueryContext(ctx,
		`SELECT requester_code, created_at, sender_name, sender_bio
		 FROM contact_requests WHERE target_code = ? ORDER BY created_at DESC`,
		caller,
	)
	if err != nil {
		return nil, nil, err
	}
	defer inRows.Close()
	for inRows.Next() {
		var (
			e    ContactRequestEntry
			name sql.NullString
			bio  sql.NullString
		)
		if err := inRows.Scan(&e.Code, &e.CreatedAt, &name, &bio); err != nil {
			return nil, nil, err
		}
		e.SenderName = ptrFromNullString(name)
		e.SenderBio = ptrFromNullString(bio)
		incoming = append(incoming, e)
	}
	if err := inRows.Err(); err != nil {
		return nil, nil, err
	}

	outRows, err := s.db.QueryContext(ctx,
		`SELECT target_code, created_at, sender_name, sender_bio
		 FROM contact_requests WHERE requester_code = ? ORDER BY created_at DESC`,
		caller,
	)
	if err != nil {
		return nil, nil, err
	}
	defer outRows.Close()
	for outRows.Next() {
		var (
			e    ContactRequestEntry
			name sql.NullString
			bio  sql.NullString
		)
		if err := outRows.Scan(&e.Code, &e.CreatedAt, &name, &bio); err != nil {
			return nil, nil, err
		}
		e.SenderName = ptrFromNullString(name)
		e.SenderBio = ptrFromNullString(bio)
		outgoing = append(outgoing, e)
	}
	if err := outRows.Err(); err != nil {
		return nil, nil, err
	}
	return incoming, outgoing, nil
}

// QueueMessage stores an encrypted message for delivery. Returns the existing record on duplicate (sender, client_msg_id).
func (s *Store) QueueMessage(ctx context.Context, msg *QueuedMessage) (*QueuedMessage, bool, error) {
	if msg.ID == "" {
		id, err := auth.GenerateUUIDv4()
		if err != nil {
			return nil, false, err
		}
		msg.ID = id
	}
	if msg.CreatedAt == 0 {
		msg.CreatedAt = time.Now().UnixMilli()
	}

	res, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO queued_messages
		 (id, client_msg_id, sender_code, recipient_code, kind, ciphertext, blob_id, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		msg.ID, msg.ClientMsgID, msg.SenderCode, msg.RecipientCode,
		msg.Kind, msg.Ciphertext, msg.BlobID, msg.CreatedAt,
	)
	if err != nil {
		return nil, false, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, false, err
	}
	if affected == 0 {
		var existing QueuedMessage
		err := s.db.QueryRowContext(ctx,
			`SELECT id, client_msg_id, sender_code, recipient_code, kind, ciphertext, blob_id, created_at
			 FROM queued_messages WHERE sender_code = ? AND client_msg_id = ?`,
			msg.SenderCode, msg.ClientMsgID,
		).Scan(&existing.ID, &existing.ClientMsgID, &existing.SenderCode, &existing.RecipientCode,
			&existing.Kind, &existing.Ciphertext, &existing.BlobID, &existing.CreatedAt)
		if err != nil {
			return nil, false, err
		}
		return &existing, true, nil
	}
	return msg, false, nil
}

// ListQueuedMessages returns all queued messages for recipient in chronological order.
func (s *Store) ListQueuedMessages(ctx context.Context, recipient string) ([]QueuedMessage, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, client_msg_id, sender_code, recipient_code, kind, ciphertext, blob_id, created_at
		 FROM queued_messages WHERE recipient_code = ? ORDER BY created_at ASC`,
		recipient,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]QueuedMessage, 0)
	for rows.Next() {
		var m QueuedMessage
		if err := rows.Scan(&m.ID, &m.ClientMsgID, &m.SenderCode, &m.RecipientCode,
			&m.Kind, &m.Ciphertext, &m.BlobID, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// DeleteQueuedMessage deletes a message after recipient acknowledgment and returns its sender code.
func (s *Store) DeleteQueuedMessage(ctx context.Context, msgID, recipient string) (senderCode string, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()

	err = tx.QueryRowContext(ctx,
		`SELECT sender_code FROM queued_messages WHERE id = ? AND recipient_code = ?`,
		msgID, recipient,
	).Scan(&senderCode)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}

	if _, err := tx.ExecContext(ctx,
		`DELETE FROM queued_messages WHERE id = ? AND recipient_code = ?`,
		msgID, recipient,
	); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return senderCode, nil
}

// CreateMissedCall persists a missed_call event for callee delivery on next connection.
func (s *Store) CreateMissedCall(ctx context.Context, callID, caller, callee, reason string) (*MissedCall, error) {
	id, err := auth.GenerateUUIDv4()
	if err != nil {
		return nil, err
	}
	nowMs := time.Now().UnixMilli()
	mc := &MissedCall{
		ID:         id,
		CallID:     callID,
		CallerCode: caller,
		CalleeCode: callee,
		Reason:     reason,
		CreatedAt:  nowMs,
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO missed_calls (id, call_id, caller_code, callee_code, reason, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		mc.ID, mc.CallID, mc.CallerCode, mc.CalleeCode, mc.Reason, mc.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return mc, nil
}

// ListMissedCalls returns pending missed call events for callee in chronological order.
func (s *Store) ListMissedCalls(ctx context.Context, callee string) ([]MissedCall, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, call_id, caller_code, callee_code, reason, created_at
		 FROM missed_calls WHERE callee_code = ? ORDER BY created_at ASC`,
		callee,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]MissedCall, 0)
	for rows.Next() {
		var mc MissedCall
		if err := rows.Scan(&mc.ID, &mc.CallID, &mc.CallerCode, &mc.CalleeCode, &mc.Reason, &mc.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, mc)
	}
	return out, rows.Err()
}

// DeleteMissedCall deletes an acknowledged missed call event owned by callee.
func (s *Store) DeleteMissedCall(ctx context.Context, eventID, callee string) error {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM missed_calls WHERE id = ? AND callee_code = ?`,
		eventID, callee,
	)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// CreateBlob saves metadata for an uploaded encrypted blob.
func (s *Store) CreateBlob(ctx context.Context, b *BlobMeta) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO blobs (id, sender_code, recipient_code, kind, size_bytes, created_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		b.ID, b.SenderCode, b.RecipientCode, b.Kind, b.SizeBytes, b.CreatedAt, b.ExpiresAt,
	)
	return err
}

// GetBlob returns blob metadata by ID.
func (s *Store) GetBlob(ctx context.Context, id string) (*BlobMeta, error) {
	var b BlobMeta
	err := s.db.QueryRowContext(ctx,
		`SELECT id, sender_code, recipient_code, kind, size_bytes, created_at, expires_at
		 FROM blobs WHERE id = ?`, id,
	).Scan(&b.ID, &b.SenderCode, &b.RecipientCode, &b.Kind, &b.SizeBytes, &b.CreatedAt, &b.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &b, nil
}

// DeleteBlob removes a blob metadata record.
func (s *Store) DeleteBlob(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM blobs WHERE id = ?`, id)
	return err
}

// TotalBlobBytes returns the total byte size of all active stored blobs.
func (s *Store) TotalBlobBytes(ctx context.Context) (int64, error) {
	var total int64
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(size_bytes), 0) FROM blobs`).Scan(&total)
	return total, err
}

// PopExpiredBlobs deletes and returns IDs of all blobs whose expires_at <= nowMs.
func (s *Store) PopExpiredBlobs(ctx context.Context, nowMs int64) ([]string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, `SELECT id FROM blobs WHERE expires_at <= ?`, nowMs)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, nil
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM blobs WHERE expires_at <= ?`, nowMs); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return ids, nil
}

// GetStats returns aggregate counters without exposing any user codes, names, or payloads.
func (s *Store) GetStats(ctx context.Context) (*Stats, error) {
	st := &Stats{}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&st.RegisteredUsers); err != nil {
		return nil, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM queued_messages`).Scan(&st.QueuedMessages); err != nil {
		return nil, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM missed_calls`).Scan(&st.PendingMissed); err != nil {
		return nil, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM blobs`).Scan(&st.StoredBlobs, &st.StoredBlobBytes); err != nil {
		return nil, err
	}
	return st, nil
}
