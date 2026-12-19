// internal/store/store_test.go
package store

import (
	"context"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

	created, err := st.CreateContactRequest(ctx, a.Code, b.Code)
	if err != nil || !created {
		t.Fatalf("expected request created, created=%v err=%v", created, err)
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
