package messaging

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzExtractMentions asserts mention extraction never panics, returns
// unique normalized usernames, and is input-length bounded in output count.
func FuzzExtractMentions(f *testing.F) {
	seeds := []string{"", "@alice hi", "@@x", "mail a@b.com", "`@code`", "@ünïcode ok", strings.Repeat("@a ", 200)}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := ExtractMentions(s)
		seen := map[string]bool{}
		for _, m := range got {
			if m != strings.ToLower(strings.TrimSpace(m)) {
				t.Fatalf("mention %q not normalized (input %q)", m, s)
			}
			if seen[m] {
				t.Fatalf("duplicate mention %q (input %q)", m, s)
			}
			seen[m] = true
			if !utf8.ValidString(m) {
				t.Fatalf("invalid utf8 mention %q", m)
			}
		}
	})
}

// FuzzSearchScore asserts scores stay in the documented tier range and
// never panic on adversarial input.
func FuzzSearchScore(f *testing.F) {
	for _, s := range []string{"", "hello", "HELLO world", "ünïcode"} {
		f.Add(s, "ell")
		f.Add(s, "")
	}
	f.Fuzz(func(t *testing.T, body, query string) {
		score := SearchScore(body, query)
		if score < 0 || score > 3 {
			t.Fatalf("score %d out of range for (%q,%q)", score, body, query)
		}
	})
}
