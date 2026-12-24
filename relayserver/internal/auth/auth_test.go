// internal/auth/auth_test.go
package auth

import (
	"strings"
	"testing"
)

func TestGenerateUserCode(t *testing.T) {
	seen := make(map[string]struct{}, 200)
	for i := 0; i < 200; i++ {
		code, err := GenerateUserCode()
		if err != nil {
			t.Fatalf("GenerateUserCode failed: %v", err)
		}
		if len(code) != 6 {
			t.Fatalf("expected 6-character code, got %q (len %d)", code, len(code))
		}
		for _, ch := range code {
			if !strings.ContainsRune(CodeAlphabet, ch) {
				t.Fatalf("code %q contains disallowed char %q", code, ch)
			}
		}
		seen[code] = struct{}{}
	}
	if len(seen) < 195 {
		t.Fatalf("unexpectedly high collision rate in 200 generated codes: unique=%d", len(seen))
	}
}

func TestNormalizeAndValidateCode(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"R9T-4W7", "R9T4W7"},
		{"r9t-4w7", "R9T4W7"},
		{"R9T4W7", "R9T4W7"},
		{"  r9t-4w7  ", "R9T4W7"},
		{"R9T4W", "R9T4W"},
		{"r9t4w", "R9T4W"},
		{"  k7m2p ", "K7M2P"},
	}
	for _, tc := range valid {
		got, err := NormalizeAndValidateCode(tc.in)
		if err != nil {
			t.Errorf("NormalizeAndValidateCode(%q) returned unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeAndValidateCode(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"   ",
		"R9-T4W7",
		"R9T-4W",
		"R9T-4W0",
		"ABCD",
		"R9T4WO",
		"R9T4WL",
		"R9T4WI",
		"R9T4W1",
		"R9T-4WI",
		"R9-T4-W7",
		"R9T4W78",
	}
	for _, in := range invalid {
		if got, err := NormalizeAndValidateCode(in); err == nil {
			t.Errorf("NormalizeAndValidateCode(%q) succeeded with %q, want error", in, got)
		}
	}
}
