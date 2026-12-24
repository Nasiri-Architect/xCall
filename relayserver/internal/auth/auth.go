// internal/auth/auth.go
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
)

// CodeAlphabet excludes ambiguous characters: O, 0, I, 1, L.
const CodeAlphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"

// CodeLength is the canonical length of newly generated user codes.
const CodeLength = 6

// LegacyCodeLength is the length of existing v1.0/v1.1 user codes.
const LegacyCodeLength = 5

// userCodePattern accepts legacy 5-char codes, canonical 6-char codes, and hyphenated XXX-XXX display codes.
var userCodePattern = regexp.MustCompile(`^(?:[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{5}|[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{6}|[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{3}-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{3})$`)

const (
	// TokenRawBytes yields a 43-character base64url authentication token.
	TokenRawBytes = 32
	// PublicKeyBytes is the raw byte length for both Ed25519 and X25519 public keys.
	PublicKeyBytes = 32
)

var (
	ErrInvalidCode      = errors.New("invalid user code format")
	ErrInvalidPublicKey = errors.New("invalid public key encoding or length")
	ErrInvalidUUID      = errors.New("invalid identifier format")
)

// GenerateUserCode creates a cryptographically random 6-character canonical code using CodeAlphabet.
func GenerateUserCode() (string, error) {
	maxIdx := big.NewInt(int64(len(CodeAlphabet)))
	b := make([]byte, CodeLength)
	for i := 0; i < CodeLength; i++ {
		n, err := rand.Int(rand.Reader, maxIdx)
		if err != nil {
			return "", err
		}
		b[i] = CodeAlphabet[n.Int64()]
	}
	return string(b), nil
}

// NormalizeAndValidateCode trims whitespace, uppercases input, validates against legacy 5-char,
// canonical 6-char, or hyphenated XXX-XXX format using CodeAlphabet, and strips '-' to return
// the canonical code (XXXXX or XXXXXX).
func NormalizeAndValidateCode(raw string) (string, error) {
	code := strings.ToUpper(strings.TrimSpace(raw))
	if !userCodePattern.MatchString(code) {
		return "", ErrInvalidCode
	}
	return strings.ReplaceAll(code, "-", ""), nil
}

// GenerateToken returns a cryptographically random auth token and its SHA-256 hex digest.
func GenerateToken() (plain string, hashHex string, err error) {
	buf := make([]byte, TokenRawBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	plain = base64.RawURLEncoding.EncodeToString(buf)
	hashHex = HashToken(plain)
	return plain, hashHex, nil
}

// HashToken returns the hex-encoded SHA-256 digest of a raw authentication token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// EqualConstantTime compares two strings in constant time.
func EqualConstantTime(a, b string) bool {
	if len(a) == 0 && len(b) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ValidatePublicKey verifies a standard or unpadded base64-encoded 32-byte public key
// and returns the canonical standard base64 string.
func ValidatePublicKey(encoded string) (string, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return "", ErrInvalidPublicKey
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(trimmed)
		if err != nil {
			return "", ErrInvalidPublicKey
		}
	}
	if len(decoded) != PublicKeyBytes {
		return "", ErrInvalidPublicKey
	}
	return base64.StdEncoding.EncodeToString(decoded), nil
}

// GenerateUUIDv4 returns a random RFC 4122 version 4 UUID string.
func GenerateUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// ValidateUUID strictly validates a canonical lowercase UUID string (prevents path traversal on blob IDs).
func ValidateUUID(id string) error {
	if len(id) != 36 {
		return ErrInvalidUUID
	}
	for i := 0; i < 36; i++ {
		c := id[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return ErrInvalidUUID
			}
			continue
		}
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		if !isHex {
			return ErrInvalidUUID
		}
	}
	return nil
}

// GenerateTurnCredentials generates ephemeral coturn TURN REST API credentials using HMAC-SHA1.
// An opaque random nonce is used in place of the user code so coturn logs never reveal user identities.
func GenerateTurnCredentials(secret string, expiryUnix int64) (username, password string, err error) {
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		return "", "", err
	}
	username = fmt.Sprintf("%d:%s", expiryUnix, hex.EncodeToString(nonce))
	mac := hmac.New(sha1.New, []byte(secret))
	_, _ = mac.Write([]byte(username))
	password = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return username, password, nil
}
