package core

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// requireValidationError fails the test unless err is non-nil and wraps
// ErrValidation (so HTTPStatus maps it to 400).
func requireValidationError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected validation error, got nil")
	}
	if !errors.Is(err, ErrValidation) {
		t.Fatalf("expected error wrapping ErrValidation, got %v", err)
	}
	if got := HTTPStatus(err); got != 400 {
		t.Fatalf("expected HTTPStatus 400 for validation error, got %d", got)
	}
}

func TestValidateUsername(t *testing.T) {
	valid := []string{
		"abc",                   // minimum length
		"alice_01",              // underscore and digits
		"a.b_c9",                // dot and underscore
		"  Alice_1  ",           // normalized: trimmed and lowercased
		strings.Repeat("a", 32), // maximum length
	}
	for _, username := range valid {
		if err := ValidateUsername(username); err != nil {
			t.Errorf("ValidateUsername(%q) = %v, want nil", username, err)
		}
	}

	invalid := []string{
		"",                      // empty
		"   ",                   // empty after normalization
		"ab",                    // too short (< 3)
		strings.Repeat("a", 33), // too long (> 32)
		"alice!",                // punctuation outside [a-z0-9_.]
		"alice-1",               // hyphen not allowed
		"alice bob",             // interior whitespace
		"alice@example",         // '@' not allowed
		"ålice",                 // non-ASCII letter
	}
	for _, username := range invalid {
		requireValidationError(t, ValidateUsername(username))
	}
}

func TestValidatePassword(t *testing.T) {
	valid := []string{
		"0123456789",                   // exactly 10
		"correct horse battery staple", // passphrase, no composition rules
		strings.Repeat("é", 10),        // 10 runes (20 bytes) — counted in runes
	}
	for _, pw := range valid {
		if err := ValidatePassword(pw); err != nil {
			t.Errorf("ValidatePassword(%q) = %v, want nil", pw, err)
		}
	}

	invalid := []string{
		"",                     // empty
		"short",                // 5 chars
		"123456789",            // 9 chars
		strings.Repeat("é", 9), // 9 runes
	}
	for _, pw := range invalid {
		requireValidationError(t, ValidatePassword(pw))
	}
}

func TestValidateMessageBody(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		kind    string
		wantErr bool
	}{
		{name: "simple text", body: "hello", kind: "text", wantErr: false},
		{name: "single rune", body: "x", kind: "text", wantErr: false},
		{name: "padded text", body: "  hi  ", kind: "text", wantErr: false},
		{name: "max runes", body: strings.Repeat("a", 10000), kind: "text", wantErr: false},
		{name: "max multibyte runes", body: strings.Repeat("é", 10000), kind: "text", wantErr: false},
		{name: "system whitespace allowed", body: "   \n\t", kind: "system", wantErr: false},
		{name: "system text", body: "alice joined", kind: "system", wantErr: false},
		{name: "empty text", body: "", kind: "text", wantErr: true},
		{name: "empty system", body: "", kind: "system", wantErr: true},
		{name: "whitespace only text", body: "   \n\t ", kind: "text", wantErr: true},
		{name: "whitespace only file", body: "   ", kind: "file", wantErr: true},
		{name: "whitespace only unknown kind", body: "   ", kind: "", wantErr: true},
		{name: "too long", body: strings.Repeat("a", 10001), kind: "text", wantErr: true},
		{name: "too long system", body: strings.Repeat("a", 10001), kind: "system", wantErr: true},
		{name: "too long multibyte", body: strings.Repeat("é", 10001), kind: "text", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateMessageBody(tt.body, tt.kind)
			if tt.wantErr {
				requireValidationError(t, err)
			} else if err != nil {
				t.Fatalf("ValidateMessageBody(%q, %q) = %v, want nil", tt.body, tt.kind, err)
			}
		})
	}
}

func TestValidateConversationName(t *testing.T) {
	valid := []string{
		"General",
		"  General Chat  ",       // surrounding whitespace trimmed for the length check
		"日本語チャンネル",               // multi-byte name
		strings.Repeat("a", 100), // maximum length
	}
	for _, name := range valid {
		if err := ValidateConversationName(name); err != nil {
			t.Errorf("ValidateConversationName(%q) = %v, want nil", name, err)
		}
	}

	invalid := []string{
		"",                       // empty (DMs skip this validator)
		"   ",                    // whitespace only
		strings.Repeat("a", 101), // too long (> 100)
		"bad\nname",              // newline control character
		"bad\tname",              // tab control character
		"bad\x00name",            // NUL control character
	}
	for _, name := range invalid {
		requireValidationError(t, ValidateConversationName(name))
	}
}

func TestValidateGroupSize(t *testing.T) {
	for _, n := range []int{1, 2, 500} {
		if err := ValidateGroupSize(n); err != nil {
			t.Errorf("ValidateGroupSize(%d) = %v, want nil", n, err)
		}
	}
	for _, n := range []int{0, -1, 501, 10000} {
		requireValidationError(t, ValidateGroupSize(n))
	}
}

func TestExtractMentions(t *testing.T) {
	tests := []struct {
		name string
		text string
		want []string
	}{
		{name: "empty", text: "", want: nil},
		{name: "no mentions", text: "hello world", want: nil},
		{name: "at start", text: "@alice hello", want: []string{"alice"}},
		{name: "normalized and ordered", text: "hi @Bob and @ALICE_1", want: []string{"bob", "alice_1"}},
		{name: "deduplicated", text: "@alice @ALICE @Alice", want: []string{"alice"}},
		{name: "dedupe keeps first order", text: "@bob @alice @bob", want: []string{"bob", "alice"}},
		{name: "punctuation boundaries", text: "(@alice), @bob_smith!", want: []string{"alice", "bob_smith"}},
		{name: "sentence period", text: "thanks @alice.", want: []string{"alice"}},
		{name: "dots and digits", text: "ping @a.b_c9 please", want: []string{"a.b_c9"}},
		{name: "email is not a mention", text: "mail bob@alice.example please", want: nil},
		{name: "second at-sign glued to word", text: "@alice@bob", want: []string{"alice"}},
		{name: "too short token skipped", text: "@ab @alice", want: []string{"alice"}},
		{name: "lone at-sign", text: "meet @ noon", want: nil},
		{name: "at-sign dot", text: "@...", want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ExtractMentions(tt.text)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("ExtractMentions(%q) = %v, want %v", tt.text, got, tt.want)
			}
		})
	}

	// A run longer than the maximum username length is skipped whole,
	// not truncated into a false mention.
	overlong := "@" + strings.Repeat("a", 33) + " @alice"
	if got, want := ExtractMentions(overlong), []string{"alice"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ExtractMentions(overlong) = %v, want %v", got, want)
	}
}

func TestRoleRank(t *testing.T) {
	tests := []struct {
		role string
		want int
	}{
		{role: RoleOwner, want: 4},
		{role: RoleAdmin, want: 3},
		{role: RoleModerator, want: 2},
		{role: RoleMember, want: 1},
		{role: "Owner", want: 4}, // case-insensitive
		{role: "ADMIN", want: 3},
		{role: "", want: 0},
		{role: "superuser", want: 0},
		{role: "user", want: 0}, // User.Role value, not a member role
	}
	for _, tt := range tests {
		if got := RoleRank(tt.role); got != tt.want {
			t.Errorf("RoleRank(%q) = %d, want %d", tt.role, got, tt.want)
		}
	}

	// Privileges are strictly ordered.
	if RoleRank(RoleOwner) <= RoleRank(RoleAdmin) ||
		RoleRank(RoleAdmin) <= RoleRank(RoleModerator) ||
		RoleRank(RoleModerator) <= RoleRank(RoleMember) ||
		RoleRank(RoleMember) <= RoleRank("") {
		t.Fatal("role ranks must be strictly descending: owner > admin > moderator > member > unknown")
	}
}

func TestHTTPStatus(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{name: "not found", err: ErrNotFound, want: 404},
		{name: "unauthorized", err: ErrUnauthorized, want: 401},
		{name: "forbidden", err: ErrForbidden, want: 403},
		{name: "blocked", err: ErrBlocked, want: 403},
		{name: "validation", err: ErrValidation, want: 400},
		{name: "conflict", err: ErrConflict, want: 409},
		{name: "rate limited", err: ErrRateLimited, want: 429},
		{name: "unsupported", err: ErrUnsupported, want: 501},
		{name: "expired", err: ErrExpired, want: 410},
		{name: "unknown error", err: errors.New("boom"), want: 500},
		{name: "nil error", err: nil, want: 500},
		{name: "wrapped validation", err: fmt.Errorf("%w: username too short", ErrValidation), want: 400},
		{name: "wrapped not found", err: fmt.Errorf("lookup: %w", ErrNotFound), want: 404},
		{name: "wrapped forbidden", err: fmt.Errorf("ban: %w", ErrForbidden), want: 403},
		{name: "double wrapped", err: fmt.Errorf("handler: %w", fmt.Errorf("%w: nope", ErrConflict)), want: 409},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := HTTPStatus(tt.err); got != tt.want {
				t.Fatalf("HTTPStatus(%v) = %d, want %d", tt.err, got, tt.want)
			}
		})
	}
}
