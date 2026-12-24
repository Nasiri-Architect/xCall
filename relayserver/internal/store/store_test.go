// internal/store/store_test.go
package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/example/relayserver/internal/auth"
)

func testKey() string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(i + 1)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func openTestStore(t *testing.T) *Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestUserRegistrationAndTokenHash(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	u, token, err := st.CreateUser(ctx, testKey(), testKey())
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}
	if len(u.Code) != auth.CodeLength {
		t.Fatalf("expected code length %d, got %d", auth.CodeLength, len(u.Code))
	}
	for _, ch := range u.Code {
		if !strings.ContainsRune(auth.CodeAlphabet, ch) {
			t.Fatalf("code %q contains disallowed char %q", u.Code, ch)
		}
	}
	if u.TokenHash == token {
		t.Fatalf("plaintext token must never be stored in database")
	}

	got, err := st.GetUserByToken(ctx, token)
	if err != nil {
		t.Fatalf("GetUserByToken failed: %v", err)
	}
	if got.Code != u.Code {
		t.Fatalf("expected code %s, got %s", u.Code, got.Code)
	}

	if _, err := st.GetUserByToken(ctx, "wrong-token"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for bad token, got %v", err)
	}
}

func TestContactsAndBlocking(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	a, _, err := st.CreateUser(ctx, testKey(), testKey())
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := st.CreateUser(ctx, testKey(), testKey())
	if err != nil {
		t.Fatal(err)
	}

	ok, err := st.IsAcceptedContact(ctx, a.Code, b.Code)
	if err != nil || ok {
		t.Fatalf("expected not contacts initially, ok=%v err=%v", ok, err)
	}

	name := "  Masoud Kamali  "
	bio := "  " + strings.Repeat("ب", 250) + "  "
	created, err := st.CreateContactRequest(ctx, a.Code, b.Code, &name, &bio)
	if err != nil || !created {
		t.Fatalf("expected request created, created=%v err=%v", created, err)
	}

	in, out, err := st.ListContactRequests(ctx, b.Code)
	if err != nil || len(in) != 1 || len(out) != 0 {
		t.Fatalf("unexpected incoming/outgoing requests: in=%+v out=%+v err=%v", in, out, err)
	}
	if in[0].SenderName == nil || *in[0].SenderName != "Masoud Kamali" {
		t.Fatalf("expected trimmed sender_name, got %v", in[0].SenderName)
	}
	if in[0].SenderBio == nil || utf8.RuneCountInString(*in[0].SenderBio) != MaxSenderBioRunes {
		t.Fatalf("expected sender_bio truncated to %d runes, got %v", MaxSenderBioRunes, in[0].SenderBio)
	}

	if err := st.AcceptContactRequest(ctx, b.Code, a.Code); err != nil {
		t.Fatalf("AcceptContactRequest failed: %v", err)
	}

	ok, err = st.IsAcceptedContact(ctx, a.Code, b.Code)
	if err != nil || !ok {
		t.Fatalf("expected accepted contact, ok=%v err=%v", ok, err)
	}

	list, err := st.ListContacts(ctx, a.Code)
	if err != nil || len(list) != 1 || list[0].Code != b.Code {
		t.Fatalf("unexpected contact list: %+v err=%v", list, err)
	}

	if err := st.BlockUser(ctx, b.Code, a.Code); err != nil {
		t.Fatalf("BlockUser failed: %v", err)
	}
	ok, err = st.IsAcceptedContact(ctx, a.Code, b.Code)
	if err != nil || ok {
		t.Fatalf("expected blocked pair not accepted, ok=%v err=%v", ok, err)
	}
	if err := st.UnblockUser(ctx, b.Code, a.Code); err != nil {
		t.Fatalf("UnblockUser failed: %v", err)
	}
}

func TestMessageQueueAndBlobExpiry(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	a, _, _ := st.CreateUser(ctx, testKey(), testKey())
	b, _, _ := st.CreateUser(ctx, testKey(), testKey())

	m, dup, err := st.QueueMessage(ctx, &QueuedMessage{
		ClientMsgID:   "cid-1",
		SenderCode:    a.Code,
		RecipientCode: b.Code,
		Kind:          "text",
		Ciphertext:    base64.StdEncoding.EncodeToString([]byte("secret-bytes")),
	})
	if err != nil || dup {
		t.Fatalf("QueueMessage failed: dup=%v err=%v", dup, err)
	}

	// Retry with same client_msg_id must deduplicate.
	m2, dup, err := st.QueueMessage(ctx, &QueuedMessage{
		ClientMsgID:   "cid-1",
		SenderCode:    a.Code,
		RecipientCode: b.Code,
		Kind:          "text",
		Ciphertext:    base64.StdEncoding.EncodeToString([]byte("secret-bytes")),
	})
	if err != nil || !dup || m2.ID != m.ID {
		t.Fatalf("expected deduplication, dup=%v err=%v", dup, err)
	}

	sender, err := st.DeleteQueuedMessage(ctx, m.ID, b.Code)
	if err != nil || sender != a.Code {
		t.Fatalf("DeleteQueuedMessage failed: sender=%s err=%v", sender, err)
	}

	expiredID, _ := auth.GenerateUUIDv4()
	if err := st.CreateBlob(ctx, &BlobMeta{
		ID:            expiredID,
		SenderCode:    a.Code,
		RecipientCode: b.Code,
		Kind:          "voice",
		SizeBytes:     42,
		CreatedAt:     time.Now().Add(-2 * time.Hour).UnixMilli(),
		ExpiresAt:     time.Now().Add(-1 * time.Hour).UnixMilli(),
	}); err != nil {
		t.Fatalf("CreateBlob failed: %v", err)
	}

	popped, err := st.PopExpiredBlobs(ctx, time.Now().UnixMilli())
	if err != nil || len(popped) != 1 || popped[0] != expiredID {
		t.Fatalf("expected expired blob popped, got %v err=%v", popped, err)
	}
}

func TestMigrateLegacyV110Database(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "legacy-v110.db")

	// Seed an exact v1.1.0 schema WITHOUT sender_name/sender_bio on contact_requests.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open legacy db: %v", err)
	}
	const legacySchema = `
CREATE TABLE users (
	code TEXT PRIMARY KEY,
	token_hash TEXT NOT NULL UNIQUE,
	ed25519_pub TEXT NOT NULL,
	x25519_pub TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	last_seen INTEGER NOT NULL
);
CREATE TABLE contact_requests (
	requester_code TEXT NOT NULL,
	target_code TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	PRIMARY KEY (requester_code, target_code),
	FOREIGN KEY (requester_code) REFERENCES users(code) ON DELETE CASCADE,
	FOREIGN KEY (target_code) REFERENCES users(code) ON DELETE CASCADE
);
CREATE TABLE contacts (
	user_low TEXT NOT NULL,
	user_high TEXT NOT NULL,
	accepted_at INTEGER NOT NULL,
	PRIMARY KEY (user_low, user_high)
);
CREATE TABLE blocks (
	blocker_code TEXT NOT NULL,
	blocked_code TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	PRIMARY KEY (blocker_code, blocked_code)
);
CREATE TABLE queued_messages (
	id TEXT PRIMARY KEY,
	client_msg_id TEXT NOT NULL,
	sender_code TEXT NOT NULL,
	recipient_code TEXT NOT NULL,
	kind TEXT NOT NULL,
	ciphertext TEXT NOT NULL,
	blob_id TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	UNIQUE(sender_code, client_msg_id)
);
CREATE TABLE missed_calls (
	id TEXT PRIMARY KEY,
	call_id TEXT NOT NULL,
	caller_code TEXT NOT NULL,
	callee_code TEXT NOT NULL,
	reason TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE TABLE blobs (
	id TEXT PRIMARY KEY,
	sender_code TEXT NOT NULL,
	recipient_code TEXT NOT NULL,
	kind TEXT NOT NULL,
	size_bytes INTEGER NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);
`
	if _, err := rawDB.Exec(legacySchema); err != nil {
		_ = rawDB.Close()
		t.Fatalf("create legacy schema: %v", err)
	}
	now := time.Now().UnixMilli()
	_, err = rawDB.Exec(
		`INSERT INTO users (code, token_hash, ed25519_pub, x25519_pub, created_at, last_seen) VALUES
		 ('R9T4W', ?, ?, ?, ?, ?),
		 ('K7M2P', ?, ?, ?, ?, ?)`,
		auth.HashToken("tok-r9"), testKey(), testKey(), now, now,
		auth.HashToken("tok-k7"), testKey(), testKey(), now, now,
	)
	if err != nil {
		_ = rawDB.Close()
		t.Fatalf("insert legacy users: %v", err)
	}
	if _, err := rawDB.Exec(`INSERT INTO contact_requests (requester_code, target_code, created_at) VALUES ('R9T4W', 'K7M2P', ?)`, now); err != nil {
		_ = rawDB.Close()
		t.Fatalf("insert legacy contact request: %v", err)
	}
	_ = rawDB.Close()

	// Open twice to verify migration is idempotent.
	st1, err := Open(dbPath)
	if err != nil {
		t.Fatalf("first Open(legacy db) failed: %v", err)
	}
	_ = st1.Close()

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("second Open(legacy db) failed: %v", err)
	}
	defer st.Close()

	// Legacy 5-char accounts remain intact without alteration.
	legacyU, err := st.GetUserByToken(ctx, "tok-r9")
	if err != nil || legacyU.Code != "R9T4W" {
		t.Fatalf("expected legacy user R9T4W preserved, got %+v err=%v", legacyU, err)
	}

	// Legacy pending request keeps NULL metadata cleanly.
	in, _, err := st.ListContactRequests(ctx, "K7M2P")
	if err != nil || len(in) != 1 || in[0].Code != "R9T4W" || in[0].SenderName != nil || in[0].SenderBio != nil {
		t.Fatalf("unexpected migrated incoming request: %+v err=%v", in, err)
	}

	// New user gets 6-character code and can send metadata to legacy 5-char user.
	newU, _, err := st.CreateUser(ctx, testKey(), testKey())
	if err != nil {
		t.Fatalf("CreateUser on migrated db failed: %v", err)
	}
	if len(newU.Code) != 6 {
		t.Fatalf("expected 6-char code for new user, got %q", newU.Code)
	}
	sn := "Ali"
	sb := "Hi"
	created, err := st.CreateContactRequest(ctx, newU.Code, "R9T4W", &sn, &sb)
	if err != nil || !created {
		t.Fatalf("CreateContactRequest new->legacy failed: created=%v err=%v", created, err)
	}
	inLegacy, _, err := st.ListContactRequests(ctx, "R9T4W")
	if err != nil || len(inLegacy) != 1 || inLegacy[0].SenderName == nil || *inLegacy[0].SenderName != "Ali" || inLegacy[0].SenderBio == nil || *inLegacy[0].SenderBio != "Hi" {
		t.Fatalf("unexpected metadata on legacy recipient: %+v err=%v", inLegacy, err)
	}
}
