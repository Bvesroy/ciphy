package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Bvesroy/ciphy/internal/core"
)

// Default bounds for the local message cache. MaxMessages is per
// conversation; MaxBytes is across all conversations and is accounted as
// the sum of the JSON-encoded sizes of the cached messages (the persisted
// file is slightly larger due to map keys and the envelope).
const (
	DefaultCacheMaxMessages = 5000
	DefaultCacheMaxBytes    = int64(64 << 20) // 64 MiB
)

// Cache is a bounded, on-disk local message cache for offline reading.
//
// It is the client-side store that makes E2EE conversations searchable and
// exportable: the server only holds ciphertext for E2EE conversations and
// cannot search them (docs/architecture/interface-contract.md), so Search
// and ExportContext here operate on the locally cached plaintext.
type Cache struct {
	Path        string
	MaxMessages int   // per conversation; <=0 means DefaultCacheMaxMessages
	MaxBytes    int64 // total across conversations; <=0 means DefaultCacheMaxBytes
	mu          sync.Mutex
	msgs        map[core.ConversationID][]core.Message
}

// cacheFileFormat is the on-disk JSON envelope for Cache.
type cacheFileFormat struct {
	Version  int                                    `json:"version"`
	Messages map[core.ConversationID][]core.Message `json:"messages"`
}

// LoadCache loads the cache at path. A missing (or empty) file yields an
// empty cache with the default bounds and no error. An empty path yields an
// in-memory-only cache: Put updates memory but persists nowhere.
func LoadCache(path string) (*Cache, error) {
	c := &Cache{
		Path:        path,
		MaxMessages: DefaultCacheMaxMessages,
		MaxBytes:    DefaultCacheMaxBytes,
		msgs:        make(map[core.ConversationID][]core.Message),
	}
	if path == "" {
		return c, nil
	}
	data, err := os.ReadFile(path) // #nosec G304 -- user's own local config/cache/download path (operator-specified)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return c, nil
		}
		return nil, fmt.Errorf("ciphy: load cache %s: %w", path, err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return c, nil
	}
	var file cacheFileFormat
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("ciphy: parse cache %s: %w", path, err)
	}
	loaded := file.Messages
	if loaded == nil {
		// Tolerate a bare map[conversationID][]Message file.
		var bare map[core.ConversationID][]core.Message
		if err := json.Unmarshal(data, &bare); err == nil {
			loaded = bare
		}
	}
	if loaded == nil {
		return c, nil
	}
	for convID, convMsgs := range loaded {
		normalized := make([]core.Message, 0, len(convMsgs))
		for _, m := range convMsgs {
			m.ConversationID = convID
			normalized = append(normalized, cacheCloneMessage(m))
		}
		merged := cacheMergeMessages(nil, normalized)
		cacheSortMessages(merged)
		if len(merged) > 0 {
			c.msgs[convID] = merged
		}
	}
	cacheTrimCandidate(c.msgs, c.cacheEffectiveMaxMessages(), c.cacheEffectiveMaxBytes())
	return c, nil
}

func (c *Cache) cacheEffectiveMaxMessages() int {
	if c != nil && c.MaxMessages > 0 {
		return c.MaxMessages
	}
	return DefaultCacheMaxMessages
}

func (c *Cache) cacheEffectiveMaxBytes() int64 {
	if c != nil && c.MaxBytes > 0 {
		return c.MaxBytes
	}
	return DefaultCacheMaxBytes
}

// Put merges msgs into the cache for convID, deduplicating by message ID
// (a repeated ID replaces the stored copy, so edits/fetches are
// idempotent), sorts oldest→newest, trims the oldest messages beyond the
// per-conversation and total-size bounds, and persists atomically
// (0600). If persistence fails, the in-memory state is left unchanged.
func (c *Cache) Put(convID core.ConversationID, msgs []core.Message) error {
	if c == nil {
		return errors.New("ciphy: cache: Put on nil cache")
	}
	if convID == "" {
		if len(msgs) > 0 {
			convID = msgs[0].ConversationID
		}
	}
	if convID == "" {
		return errors.New("ciphy: cache: Put with empty conversation id")
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.msgs == nil {
		c.msgs = make(map[core.ConversationID][]core.Message)
	}

	// Build the candidate state without mutating the live one, so a
	// persistence failure rolls back for free.
	candidate := make(map[core.ConversationID][]core.Message, len(c.msgs))
	for id, convMsgs := range c.msgs {
		candidate[id] = convMsgs
	}
	incoming := make([]core.Message, 0, len(msgs))
	for _, m := range msgs {
		m.ConversationID = convID
		incoming = append(incoming, cacheCloneMessage(m))
	}
	merged := cacheMergeMessages(candidate[convID], incoming)
	cacheSortMessages(merged)
	candidate[convID] = merged

	cacheTrimCandidate(candidate, c.cacheEffectiveMaxMessages(), c.cacheEffectiveMaxBytes())

	if err := c.cachePersistLocked(candidate); err != nil {
		return err
	}
	c.msgs = candidate
	return nil
}

// List returns a copy of the cached messages for convID, oldest→newest.
func (c *Cache) List(convID core.ConversationID) []core.Message {
	return c.cacheSnapshot(convID)
}

// Search returns the cached messages in convID whose Body contains query
// as a case-insensitive substring, oldest→newest. This is the local
// search path for E2EE conversations: it runs only on the client, over
// locally cached plaintext. An empty (or whitespace-only) query matches
// nothing.
func (c *Cache) Search(convID core.ConversationID, query string) []core.Message {
	query = strings.TrimSpace(query)
	if query == "" {
		return []core.Message{}
	}
	snapshot := c.cacheSnapshot(convID)
	out := make([]core.Message, 0, len(snapshot))
	for _, m := range snapshot {
		if cacheContainsFold(m.Body, query) {
			out = append(out, m)
		}
	}
	return out
}

// SearchAll searches every cached conversation (case-fold substring),
// returning matches oldest-first. This is the local E2EE search path:
// bodies in the cache are the locally decrypted forms (see CLI cachePut).
func (c *Cache) SearchAll(query string) []core.Message {
	query = strings.TrimSpace(query)
	if query == "" {
		return []core.Message{}
	}
	c.mu.Lock()
	convIDs := make([]core.ConversationID, 0, len(c.msgs))
	for id := range c.msgs {
		convIDs = append(convIDs, id)
	}
	c.mu.Unlock()
	out := make([]core.Message, 0)
	for _, id := range convIDs {
		out = append(out, c.Search(id, query)...)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		if out[i].ConversationID != out[j].ConversationID {
			return out[i].ConversationID < out[j].ConversationID
		}
		return out[i].Seq < out[j].Seq
	})
	return out
}

// ExportContext renders a bounded plain-text transcript of convID,
// oldest→newest, suitable for LLM/context use. Each message is one entry:
// "[<RFC3339 timestamp>] <senderID>: <body>". When the transcript exceeds
// maxChars (counted in runes), the oldest messages are dropped, a
// "[truncated N earlier message(s)]" marker is prepended, and the newest
// messages that fit are kept (a single oversized newest message is cut
// to its last fitting runes). The result never exceeds maxChars runes;
// maxChars <= 0 yields "".
func (c *Cache) ExportContext(convID core.ConversationID, maxChars int) string {
	if maxChars <= 0 {
		return ""
	}
	snapshot := c.cacheSnapshot(convID)
	if len(snapshot) == 0 {
		return ""
	}
	lines := make([]string, 0, len(snapshot))
	for _, m := range snapshot {
		lines = append(lines, cacheFormatMessageLine(m))
	}
	full := strings.Join(lines, "\n")
	if utf8.RuneCountInString(full) <= maxChars {
		return full
	}

	markerFor := func(omitted int) string {
		if omitted <= 0 {
			return ""
		}
		return fmt.Sprintf("[truncated %d earlier message(s)]\n", omitted)
	}

	// Keep the newest whole lines that fit alongside the marker. Adding
	// an older line only grows the total, so stop at the first overflow.
	prefix := make([]int, len(lines)+1)
	for i, line := range lines {
		prefix[i+1] = prefix[i] + utf8.RuneCountInString(line)
	}
	joinedRunes := func(start int) int {
		n := len(lines) - start
		if n <= 0 {
			return 0
		}
		return prefix[len(lines)] - prefix[start] + (n - 1) // "\n" separators
	}
	keptStart := len(lines)
	for start := len(lines) - 1; start >= 0; start-- {
		if utf8.RuneCountInString(markerFor(start))+joinedRunes(start) > maxChars {
			break
		}
		keptStart = start
	}

	if keptStart < len(lines) {
		return markerFor(keptStart) + strings.Join(lines[keptStart:], "\n")
	}

	// Even the newest line alone (plus marker) exceeds the budget: keep
	// its tail so the result stays within maxChars runes.
	marker := markerFor(len(lines) - 1)
	budget := maxChars - utf8.RuneCountInString(marker)
	if budget <= 0 {
		return cacheTruncateRunes(marker, maxChars)
	}
	return marker + cacheTailRunes(lines[len(lines)-1], budget)
}

// cacheSnapshot returns deep copies of convID's messages, sorted
// oldest→newest, under the lock.
func (c *Cache) cacheSnapshot(convID core.ConversationID) []core.Message {
	if c == nil {
		return []core.Message{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	src := c.msgs[convID]
	out := make([]core.Message, 0, len(src))
	for _, m := range src {
		out = append(out, cacheCloneMessage(m))
	}
	cacheSortMessages(out)
	return out
}

// cachePersistLocked writes candidate to c.Path atomically (0600) unless
// the cache is in-memory only. Callers must hold c.mu.
func (c *Cache) cachePersistLocked(candidate map[core.ConversationID][]core.Message) error {
	if c.Path == "" {
		return nil
	}
	data, err := json.MarshalIndent(cacheFileFormat{Version: 1, Messages: candidate}, "", "  ")
	if err != nil {
		return fmt.Errorf("ciphy: encode cache: %w", err)
	}
	data = append(data, '\n')
	if err := cacheWriteFileAtomic(c.Path, data, 0o600); err != nil {
		return fmt.Errorf("ciphy: persist cache %s: %w", c.Path, err)
	}
	return nil
}

// cacheWriteFileAtomic is an independent atomic-write helper for the
// cache (temp file in the same directory + fsync + rename, parent dirs
// 0700). It deliberately does not reuse config.go's writeFileAtomic so
// this file compiles and is owned independently of parallel client files.
func cacheWriteFileAtomic(path string, data []byte, perm fs.FileMode) error {
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("ciphy: create directory %s: %w", dir, err)
		}
	}
	tmp, err := os.CreateTemp(dir, ".ciphy-cache-tmp-*")
	if err != nil {
		return fmt.Errorf("ciphy: create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		return cleanup(fmt.Errorf("ciphy: chmod temp file: %w", err))
	}
	if _, err := tmp.Write(data); err != nil {
		return cleanup(fmt.Errorf("ciphy: write temp file %s: %w", tmpName, err))
	}
	if err := tmp.Sync(); err != nil {
		return cleanup(fmt.Errorf("ciphy: sync temp file %s: %w", tmpName, err))
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("ciphy: close temp file %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("ciphy: rename temp file to %s: %w", path, err)
	}
	return nil
}

// cacheDedupKey returns the merge key for m, or "" if m carries neither an
// ID nor a (sender, client-msg-id) idempotency key; such messages are
// always appended, never merged.
func cacheDedupKey(m core.Message) string {
	if m.ID != "" {
		return "id:" + string(m.ID)
	}
	if m.ClientMsgID != "" {
		return "cli:" + string(m.SenderID) + ":" + m.ClientMsgID
	}
	return ""
}

// cacheMergeMessages returns a new slice: existing with incoming merged
// in, later copies winning on duplicate keys.
func cacheMergeMessages(existing, incoming []core.Message) []core.Message {
	out := make([]core.Message, 0, len(existing)+len(incoming))
	index := make(map[string]int, len(existing)+len(incoming))
	appendMsg := func(m core.Message) {
		key := cacheDedupKey(m)
		if key != "" {
			if pos, ok := index[key]; ok {
				out[pos] = cacheCloneMessage(m)
				return
			}
			index[key] = len(out)
		}
		out = append(out, cacheCloneMessage(m))
	}
	for _, m := range existing {
		appendMsg(m)
	}
	for _, m := range incoming {
		appendMsg(m)
	}
	return out
}

func cacheMessageLess(a, b core.Message) bool {
	if a.Seq != b.Seq && a.Seq != 0 && b.Seq != 0 {
		return a.Seq < b.Seq
	}
	if !a.CreatedAt.Equal(b.CreatedAt) {
		return a.CreatedAt.Before(b.CreatedAt)
	}
	if a.Seq != b.Seq {
		return a.Seq < b.Seq
	}
	return a.ID < b.ID
}

func cacheSortMessages(msgs []core.Message) {
	sort.SliceStable(msgs, func(i, j int) bool {
		return cacheMessageLess(msgs[i], msgs[j])
	})
}

func cacheMessageSize(m core.Message) int64 {
	b, err := json.Marshal(m)
	if err != nil {
		return int64(len(m.Body)) + 128
	}
	return int64(len(b))
}

// cacheTrimCandidate enforces the per-conversation count bound and then
// the total-bytes bound (dropping globally oldest messages first) on a
// candidate state. Convs slices must already be sorted oldest→newest.
func cacheTrimCandidate(candidate map[core.ConversationID][]core.Message, maxMessages int, maxBytes int64) {
	if maxMessages > 0 {
		for convID, convMsgs := range candidate {
			if len(convMsgs) > maxMessages {
				convMsgs = convMsgs[len(convMsgs)-maxMessages:]
				candidate[convID] = convMsgs
			}
			if len(candidate[convID]) == 0 {
				delete(candidate, convID)
			}
		}
	}
	if maxBytes <= 0 {
		return
	}
	var total int64
	for _, convMsgs := range candidate {
		for _, m := range convMsgs {
			total += cacheMessageSize(m)
		}
	}
	for total > maxBytes {
		convIDs := make([]core.ConversationID, 0, len(candidate))
		for convID := range candidate {
			if len(candidate[convID]) > 0 {
				convIDs = append(convIDs, convID)
			}
		}
		if len(convIDs) == 0 {
			break
		}
		sort.Slice(convIDs, func(i, j int) bool { return convIDs[i] < convIDs[j] })
		oldestConv := convIDs[0]
		for _, convID := range convIDs[1:] {
			head, curOldest := candidate[convID][0], candidate[oldestConv][0]
			if cacheMessageLess(head, curOldest) ||
				(!cacheMessageLess(curOldest, head) && !cacheMessageLess(head, curOldest) &&
					(string(head.ID) < string(curOldest.ID) ||
						(head.ID == curOldest.ID && convID < oldestConv))) {
				oldestConv = convID
			}
		}
		removed := candidate[oldestConv][0]
		total -= cacheMessageSize(removed)
		rest := candidate[oldestConv][1:]
		if len(rest) == 0 {
			delete(candidate, oldestConv)
		} else {
			candidate[oldestConv] = rest
		}
	}
}

// cacheCloneMessage deep-copies the reference-typed fields of m.
func cacheCloneMessage(m core.Message) core.Message {
	out := m
	if m.WrappedKeys != nil {
		out.WrappedKeys = make(map[string]string, len(m.WrappedKeys))
		for k, v := range m.WrappedKeys {
			out.WrappedKeys[k] = v
		}
	}
	if m.FileIDs != nil {
		out.FileIDs = append([]core.FileID(nil), m.FileIDs...)
	}
	if m.Mentions != nil {
		out.Mentions = append([]string(nil), m.Mentions...)
	}
	if m.Reactions != nil {
		out.Reactions = make(map[string][]core.UserID, len(m.Reactions))
		for k, v := range m.Reactions {
			out.Reactions[k] = append([]core.UserID(nil), v...)
		}
	}
	if m.ScheduledFor != nil {
		t := *m.ScheduledFor
		out.ScheduledFor = &t
	}
	if m.EditedAt != nil {
		t := *m.EditedAt
		out.EditedAt = &t
	}
	if m.DeletedAt != nil {
		t := *m.DeletedAt
		out.DeletedAt = &t
	}
	return out
}

// cacheContainsFold reports whether s contains query under Unicode simple
// case folding. It first tries a lower-cased substring search (fast path
// covering most scripts), then falls back to a rune-wise EqualFold scan,
// which also equates e.g. Σ/ς that ToLower keeps distinct.
func cacheContainsFold(s, query string) bool {
	if strings.Contains(strings.ToLower(s), strings.ToLower(query)) {
		return true
	}
	sRunes, qRunes := []rune(s), []rune(query)
	if len(qRunes) == 0 || len(qRunes) > len(sRunes) {
		return false
	}
	for i := 0; i+len(qRunes) <= len(sRunes); i++ {
		if strings.EqualFold(string(sRunes[i:i+len(qRunes)]), query) {
			return true
		}
	}
	return false
}

func cacheFormatMessageLine(m core.Message) string {
	sender := string(m.SenderID)
	if sender == "" {
		sender = "unknown"
	}
	body := strings.TrimSpace(m.Body)
	var b strings.Builder
	if !m.CreatedAt.IsZero() {
		b.WriteString(m.CreatedAt.Format(time.RFC3339))
		b.WriteString(" ")
	}
	b.WriteString(sender)
	b.WriteString(": ")
	b.WriteString(body)
	return b.String()
}

func cacheTruncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes])
}

func cacheTailRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[len(r)-maxRunes:])
}
