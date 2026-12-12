package core

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Validation bounds shared by clients and the server. Keeping them here —
// next to the domain types in core.go — means the CLI, TUI, and server all
// enforce identical limits instead of drifting copies.
const (
	MinUsernameLen = 3
	MaxUsernameLen = 32

	MinPasswordLen = 10

	MinMessageBodyRunes = 1
	MaxMessageBodyRunes = 10000

	MinConversationNameRunes = 1
	MaxConversationNameRunes = 100

	// MaxGroupSize is the maximum number of members in a group conversation,
	// counting the owner.
	MaxGroupSize = 500
)

// ValidateUsername reports whether username is a valid Ciphy username:
// 3–32 characters from [a-z0-9_.] after normalization (see
// NormalizeUsername, which trims surrounding whitespace and lowercases).
// The check runs on the normalized form, so "  Alice  " is accepted;
// callers must persist NormalizeUsername(username), not the raw input.
func ValidateUsername(username string) error {
	normalized := NormalizeUsername(username)
	if n := utf8.RuneCountInString(normalized); n < MinUsernameLen || n > MaxUsernameLen {
		return fmt.Errorf("%w: username must be %d-%d characters", ErrValidation, MinUsernameLen, MaxUsernameLen)
	}
	for _, r := range normalized {
		if !isUsernameRune(r) {
			return fmt.Errorf("%w: username may only contain lowercase letters, digits, '_' and '.'", ErrValidation)
		}
	}
	return nil
}

// ValidatePassword reports whether password meets the minimum length policy
// (>= 10 characters, counted in runes). No composition rules are imposed:
// length is the only requirement, and passwords are hashed with Argon2id by
// the server (see docs/architecture/interface-contract.md).
func ValidatePassword(password string) error {
	if utf8.RuneCountInString(password) < MinPasswordLen {
		return fmt.Errorf("%w: password must be at least %d characters", ErrValidation, MinPasswordLen)
	}
	return nil
}

// ValidateMessageBody reports whether body is an acceptable message body for
// a message of the given kind (Message.Kind: "text", "file", or "system"):
// 1–10000 runes, and not all-whitespace unless kind is "system" (system
// notices may legitimately be blank-ish, user messages may not). The rune
// count is the decoded length, so multi-byte characters count once.
func ValidateMessageBody(body string, kind string) error {
	n := utf8.RuneCountInString(body)
	if n < MinMessageBodyRunes || n > MaxMessageBodyRunes {
		return fmt.Errorf("%w: message body must be %d-%d characters", ErrValidation, MinMessageBodyRunes, MaxMessageBodyRunes)
	}
	if kind != "system" && strings.TrimSpace(body) == "" {
		return fmt.Errorf("%w: message body must not be all whitespace", ErrValidation)
	}
	return nil
}

// ValidateConversationName reports whether name is an acceptable name for a
// named conversation (group, community, channel, room): 1–100 characters
// after trimming surrounding whitespace, with no control characters.
// DM conversations are nameless by design — callers creating a DM must not
// call this validator with the DM's empty name.
func ValidateConversationName(name string) error {
	trimmed := strings.TrimSpace(name)
	if n := utf8.RuneCountInString(trimmed); n < MinConversationNameRunes || n > MaxConversationNameRunes {
		return fmt.Errorf("%w: conversation name must be %d-%d characters", ErrValidation, MinConversationNameRunes, MaxConversationNameRunes)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: conversation name must not contain control characters", ErrValidation)
		}
	}
	return nil
}

// ValidateGroupSize reports whether n is an acceptable group size: between
// 1 and MaxGroupSize members inclusive, counting the owner.
func ValidateGroupSize(n int) error {
	if n < 1 || n > MaxGroupSize {
		return fmt.Errorf("%w: group size must be between 1 and %d members", ErrValidation, MaxGroupSize)
	}
	return nil
}

// ExtractMentions returns the usernames mentioned in text, normalized with
// NormalizeUsername, de-duplicated, in order of first appearance. It
// returns nil when the text contains no mentions.
//
// A mention is '@' followed by a maximal run of [A-Za-z0-9_.] whose length,
// after stripping any trailing '.' sentence punctuation, is 3–32 characters
// (the ValidateUsername bounds; longer runs are skipped whole rather than
// truncated, and shorter runs are not mentions). The '@' must not be
// immediately preceded by a username character, so addresses such as
// "bob@alice.example" do not produce a spurious mention. Surrounding
// punctuation is fine: "(@alice)" mentions alice.
func ExtractMentions(text string) []string {
	var mentions []string
	seen := make(map[string]bool)
	for i := 0; i < len(text); i++ {
		if text[i] != '@' {
			continue
		}
		if i > 0 && isUsernameByte(text[i-1]) {
			continue // e.g. the '@' in an email address
		}
		j := i + 1
		for j < len(text) && isUsernameByte(text[j]) {
			j++
		}
		token := strings.TrimRight(text[i+1:j], ".")
		if len(token) < MinUsernameLen || len(token) > MaxUsernameLen {
			i = j - 1
			continue
		}
		name := NormalizeUsername(token)
		if !seen[name] {
			seen[name] = true
			mentions = append(mentions, name)
		}
		i = j - 1
	}
	return mentions
}

// isUsernameRune reports whether r is allowed in a (normalized) username.
func isUsernameRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '.'
}

// isUsernameByte is isUsernameRune for ASCII bytes, plus uppercase letters
// (mentions are matched case-insensitively and normalized afterwards).
func isUsernameByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '.'
}
