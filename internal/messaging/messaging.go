// Package messaging provides pure, dependency-free helpers over
// core.Message values: mention extraction, idempotency keys, display
// ordering, offline-history merging, visibility filtering, local search
// ranking, and due-scheduled selection.
//
// Delivery semantics (docs/architecture/interface-contract.md): transport is
// at-least-once, so duplicates are normal; (sender, ClientMsgID) idempotent
// insertion via DedupKey makes it effectively-once. Ordering is by the
// per-conversation Seq. Nothing here performs I/O, mutates its inputs
// (SortMessagesForDisplay, MergeHistories, FilterVisible and
// RankSearchResults return fresh slices), or parses encrypted bodies —
// callers pass plaintext Body values (E2EE search/extraction is a local,
// client-side concern per the contract).
//
// All helpers are O(n log n) or better in the number of messages (mention
// extraction and SearchScore are linear scans over the body runes/bytes).
package messaging

import (
	"cmp"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Bvesroy/ciphy/internal/core"
)

// isMentionStart reports whether r may begin a username after '@'.
func isMentionStart(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_'
}

// isMentionRune reports whether r may appear inside a username.
func isMentionRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '.' || r == '-'
}

// isMentionBlocker reports whether a preceding rune disqualifies a mention.
// A letter/digit/username punctuation before '@' means the '@' belongs to a
// larger token — most importantly an email address ("bob@example.com") — and
// is not a mention.
func isMentionBlocker(r rune) bool {
	switch r {
	case '_', '.', '-', '+', '%', '@':
		return true
	}
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

// ExtractMentions returns the unique @usernames mentioned in body, in
// first-appearance order, normalized with core.NormalizeUsername
// (lowercased, '@' removed). It returns nil when there are no mentions.
//
// Rules:
//   - A username is a letter/digit/'_' start followed by letters, digits,
//     '_', '.' or '-' (unicode letters/digits included); trailing '.'/'-'
//     sentence punctuation is trimmed ("@alice." -> "alice").
//   - Email-like tokens are ignored: an '@' preceded by a letter, digit or
//     '_'/'.'/'-'/'+'/'%'/'@' starts no mention ("bob@example.com").
//   - Mentions inside code are ignored: backtick runs open code spans
//     (single, double, or fenced ``` blocks) closed by a run of at least the
//     same length; an unterminated fence swallows the rest of the body.
//   - "\@" and "\`" are escaped literals and start nothing.
func ExtractMentions(body string) []string {
	if body == "" {
		return nil
	}
	runes := []rune(body)
	var out []string
	seen := make(map[string]bool)
	inCode := false
	fence := 0
	for i := 0; i < len(runes); {
		r := runes[i]
		if r == '`' {
			n := 0
			for i+n < len(runes) && runes[i+n] == '`' {
				n++
			}
			switch {
			case !inCode:
				inCode, fence = true, n
			case n >= fence:
				inCode, fence = false, 0
			}
			i += n
			continue
		}
		if inCode {
			i++
			continue
		}
		if r == '\\' && i+1 < len(runes) && (runes[i+1] == '@' || runes[i+1] == '`') {
			i += 2
			continue
		}
		if r != '@' {
			i++
			continue
		}
		if i > 0 && isMentionBlocker(runes[i-1]) {
			i++
			continue
		}
		j := i + 1
		if j >= len(runes) || !isMentionStart(runes[j]) {
			i++
			continue
		}
		for j < len(runes) && isMentionRune(runes[j]) {
			j++
		}
		name := runes[i+1 : j]
		for len(name) > 0 && (name[len(name)-1] == '.' || name[len(name)-1] == '-') {
			name = name[:len(name)-1]
		}
		if len(name) > 0 {
			normalized := core.NormalizeUsername(string(name))
			if normalized != "" && !seen[normalized] {
				seen[normalized] = true
				out = append(out, normalized)
			}
		}
		i = j
	}
	return out
}

// DedupKey returns the idempotency key for a message send, identifying the
// (sender, clientMsgID) pair the store treats as unique per conversation:
// at-least-once delivery plus this key gives effectively-once insertion.
//
// The encoding is length-prefixed ("<len(sender)>:<sender>|<clientMsgID>")
// so distinct pairs can never collide by concatenation ambiguity —
// DedupKey("ab", "c") != DedupKey("a", "bc") — unlike a naive
// sender+"/"+clientMsgID join. Both parts are used verbatim (opaque IDs);
// callers must supply a non-empty clientMsgID they generated.
func DedupKey(sender core.UserID, clientMsgID string) string {
	var b strings.Builder
	b.Grow(len(sender) + len(clientMsgID) + 8)
	b.WriteString(strconv.Itoa(len(sender)))
	b.WriteByte(':')
	b.WriteString(string(sender))
	b.WriteByte('|')
	b.WriteString(clientMsgID)
	return b.String()
}

// compareForDisplay is the canonical display order: Seq ascending, then
// CreatedAt ascending, then ID ascending. It is a total order for distinct
// messages in a conversation, so sorts are deterministic.
func compareForDisplay(a, b core.Message) int {
	if c := cmp.Compare(a.Seq, b.Seq); c != 0 {
		return c
	}
	if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
		return c
	}
	return cmp.Compare(string(a.ID), string(b.ID))
}

// sortMessagesForDisplay sorts msgs in place (see compareForDisplay).
func sortMessagesForDisplay(msgs []core.Message) {
	slices.SortStableFunc(msgs, compareForDisplay)
}

// SortMessagesForDisplay returns a copy of msgs sorted for display (Seq,
// then CreatedAt, then ID). The input slice is not modified. O(n log n).
func SortMessagesForDisplay(msgs []core.Message) []core.Message {
	out := slices.Clone(msgs)
	sortMessagesForDisplay(out)
	return out
}

// timeOrZero dereferences an optional timestamp, returning the zero time for nil.
func timeOrZero(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

// isNewerVersion reports whether candidate is a later lifecycle version of
// existing (same ID): a later EditedAt wins, then a later DeletedAt (a
// deletion is a later lifecycle step than an unedited live copy). Ties keep
// the existing copy, making merges deterministic (first-seen wins).
func isNewerVersion(candidate, existing core.Message) bool {
	if ce, ee := timeOrZero(candidate.EditedAt), timeOrZero(existing.EditedAt); !ce.Equal(ee) {
		return ce.After(ee)
	}
	if cd, ed := timeOrZero(candidate.DeletedAt), timeOrZero(existing.DeletedAt); !cd.Equal(ed) {
		return cd.After(ed)
	}
	return false
}

// MergeHistories unions two histories (e.g. local and server copies during
// offline sync), deduplicating by message ID, and returns the result in
// display order (see SortMessagesForDisplay). Neither input is modified.
//
// When the same ID appears with different content, the later lifecycle
// version wins (see isNewerVersion); identical copies collapse to one.
// Messages with an empty ID have no identity to dedup by and are all kept.
// O(n log n): one hash-indexed pass plus the final sort.
func MergeHistories(a, b []core.Message) []core.Message {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	merged := make([]core.Message, 0, len(a)+len(b))
	index := make(map[core.MessageID]int, len(a)+len(b))
	consider := func(msgs []core.Message) {
		for _, m := range msgs {
			if m.ID == "" {
				merged = append(merged, m)
				continue
			}
			if pos, ok := index[m.ID]; ok {
				if isNewerVersion(m, merged[pos]) {
					merged[pos] = m
				}
				continue
			}
			index[m.ID] = len(merged)
			merged = append(merged, m)
		}
	}
	consider(a)
	consider(b)
	sortMessagesForDisplay(merged)
	return merged
}

// NextSeqHint returns the next per-conversation sequence number to expect
// after msgs: max(Seq)+1, or 1 when msgs is empty or all Seq are 0 (seq
// numbering starts at 1). It saturates at math.MaxInt64 instead of wrapping.
// O(n).
func NextSeqHint(msgs []core.Message) int64 {
	var max int64
	for _, m := range msgs {
		if m.Seq > max {
			max = m.Seq
		}
	}
	if max == math.MaxInt64 {
		return max
	}
	return max + 1
}

// FilterVisible returns the messages visible to a viewer, in input order,
// as copies (the input is not modified):
//   - messages from senders in viewerBlocked are dropped entirely (a nil or
//     empty map blocks nobody);
//   - deleted messages (DeletedAt set) are kept as tombstones with Body
//     blanked, so no deleted content leaks but conversation structure and
//     ordering survive. All other fields are preserved unchanged.
//
// O(n). Compose with SortMessagesForDisplay if display order is needed.
func FilterVisible(msgs []core.Message, viewerBlocked map[core.UserID]bool) []core.Message {
	var out []core.Message
	for _, m := range msgs {
		if viewerBlocked[m.SenderID] {
			continue
		}
		if m.DeletedAt != nil {
			m.Body = ""
		}
		out = append(out, m)
	}
	return out
}

// Search scores, highest first. See SearchScore.
const (
	scoreWholeWord = 3 // query occurs as a whole word/phrase
	scoreSubstring = 2 // query occurs inside the body, not only at its start
	scorePrefix    = 1 // query occurs only as a prefix of the body
)

// isSearchWordRune reports whether r glues a word together for whole-word
// detection (unicode letters/digits and '_').
func isSearchWordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_'
}

// isWholeWordAt reports whether s[pos:end] (non-empty) is flanked by
// non-word runes or string edges.
func isWholeWordAt(s string, pos, end int) bool {
	if pos > 0 {
		if r, _ := utf8.DecodeLastRuneInString(s[:pos]); isSearchWordRune(r) {
			return false
		}
	}
	if end < len(s) {
		if r, _ := utf8.DecodeRuneInString(s[end:]); isSearchWordRune(r) {
			return false
		}
	}
	return true
}

// SearchScore scores how well body matches query (case-insensitive,
// unicode-aware via strings.ToLower); 0 means no match. Tiers, highest
// first: whole-word (the query occurs bounded by non-word characters or
// string edges) > substring (the query occurs somewhere in the body, not
// solely as its prefix) > prefix (the query occurs only at the very start
// of the trimmed body, glued to following word characters, e.g. body
// "catapult" for query "cat"). An empty/whitespace query never matches.
func SearchScore(body, query string) int {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" || body == "" {
		return 0
	}
	b := strings.ToLower(strings.TrimSpace(body))
	if !strings.Contains(b, q) {
		return 0
	}
	hasSubstring := false
	for start := 0; start+len(q) <= len(b); {
		idx := strings.Index(b[start:], q)
		if idx < 0 {
			break
		}
		pos := start + idx
		if isWholeWordAt(b, pos, pos+len(q)) {
			return scoreWholeWord
		}
		if pos > 0 {
			hasSubstring = true
		}
		start = pos + 1
	}
	if hasSubstring {
		return scoreSubstring
	}
	return scorePrefix
}

// RankSearchResults returns the messages whose Body matches query
// (SearchScore > 0), best match first. Equal scores fall back to display
// order (Seq, CreatedAt, ID ascending) so ranking is deterministic. The
// input is not modified; an empty query or no matches yields nil.
// Scores are computed once per message: O(n) scoring + O(n log n) sort.
func RankSearchResults(msgs []core.Message, query string) []core.Message {
	type scored struct {
		msg   core.Message
		score int
	}
	var ranked []scored
	for _, m := range msgs {
		if s := SearchScore(m.Body, query); s > 0 {
			ranked = append(ranked, scored{msg: m, score: s})
		}
	}
	slices.SortStableFunc(ranked, func(a, b scored) int {
		if c := cmp.Compare(b.score, a.score); c != 0 {
			return c
		}
		return compareForDisplay(a.msg, b.msg)
	})
	out := make([]core.Message, 0, len(ranked))
	for _, r := range ranked {
		out = append(out, r.msg)
	}
	return out
}

// DueScheduled returns, in input order, the scheduled messages that are due
// at now: ScheduledFor set and not after now (exactly now is due). It
// excludes unscheduled messages (ScheduledFor nil — those are immediate
// messages, not scheduler work), future-scheduled messages, and deleted
// messages (a tombstone must never be sent). O(n).
func DueScheduled(msgs []core.Message, now time.Time) []core.Message {
	var out []core.Message
	for _, m := range msgs {
		if m.ScheduledFor == nil || m.DeletedAt != nil {
			continue
		}
		if m.ScheduledFor.After(now) {
			continue
		}
		out = append(out, m)
	}
	return out
}
