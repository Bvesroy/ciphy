// Package analytics provides pure, deterministic aggregation over Ciphy
// domain values: an admin snapshot (totals, last-24h activity, top
// conversations, approximate storage), per-day message counts, and audit
// action counts.
//
// Privacy: this package reads only aggregate inputs — IDs, timestamps,
// file sizes, presence last-seen times, and audit action names. It never
// inspects message bodies (Message.Body, wrapped keys, reactions, ...),
// file names, or audit details/targets, and no Snapshot field can carry
// any of them. Callers that need visible-only counts (for example,
// excluding tombstones) filter their slices before calling; these
// functions count every supplied record as-is.
//
// Determinism: nothing here performs I/O, reads a clock, or mutates its
// inputs. Ordered output (TopConversations) is fully sorted with a
// tie-break, so equal inputs always produce equal outputs regardless of
// map iteration order.
//
// Window semantics (SnapshotFrom and DailyCounts): the last-24h window is
// the closed interval [now-24h, now] — a timestamp exactly 24h before now,
// or exactly now, counts; anything after now does not.
package analytics

import (
	"cmp"
	"slices"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
)

// TopConversationLimit caps Snapshot.TopConversations.
const TopConversationLimit = 5

// dateLayout is the UTC calendar-day key format used by DailyCounts.
const dateLayout = "2006-01-02"

// ConvCount is a per-conversation message count in a Snapshot.
type ConvCount struct {
	ConversationID core.ConversationID `json:"conversation_id"`
	Count          int                 `json:"count"`
}

// Snapshot is an aggregate view over the supplied messages, users, files,
// and presence records at one instant. See SnapshotFrom for the exact
// counting rules; all fields carry aggregates only.
type Snapshot struct {
	MessagesTotal      int         `json:"messages_total"`
	MessagesLast24h    int         `json:"messages_last_24h"`
	ActiveUsers24h     int         `json:"active_users_24h"`
	FilesTotal         int         `json:"files_total"`
	StorageBytesApprox int64       `json:"storage_bytes_approx"`
	TopConversations   []ConvCount `json:"top_conversations"`
	GeneratedAt        time.Time   `json:"generated_at"`
}

// inLast24h reports whether t is in the closed interval [now-24h, now].
func inLast24h(t, now time.Time) bool {
	return !t.Before(now.Add(-24*time.Hour)) && !t.After(now)
}

// SnapshotFrom aggregates msgs, users, files, and presence as of now
// (GeneratedAt is now, exactly as supplied). It does not mutate its inputs.
//
// Counting rules:
//
//   - MessagesTotal is len(msgs), and FilesTotal is len(files) — every
//     supplied record counts, including tombstones and future-dated rows.
//   - MessagesLast24h counts messages whose CreatedAt lies in
//     [now-24h, now] (both endpoints inclusive). Future-dated messages are
//     excluded here (but included in MessagesTotal and TopConversations).
//   - ActiveUsers24h is the number of distinct eligible users who either
//     sent a message in the window or have a Presence.LastSeen in the
//     window. Presence counts regardless of Status: a user seen within the
//     window was active in it, even if they have since gone offline. The
//     presence map key is the authoritative user ID (Presence.UserID in
//     the value is ignored). When users is non-empty it acts as the
//     roster: only listed users count, and a user disabled at or before
//     now (DisabledAt != nil && !DisabledAt.After(now)) does not. When
//     users is empty, no roster filtering is applied. Empty sender/map
//     IDs never count.
//   - StorageBytesApprox sums FileMeta.Size (stored bytes, per core);
//     OriginalSize is ignored and negative sizes (corrupt rows) add 0.
//   - TopConversations ranks every supplied message by ConversationID
//     (empty IDs skipped), ordered by count descending with ties broken
//     by conversation ID ascending, capped at TopConversationLimit. It is
//     never nil.
func SnapshotFrom(now time.Time, msgs []core.Message, users []core.User, files []core.FileMeta, presence map[core.UserID]core.Presence) Snapshot {
	// Roster filter: nil known means "no roster supplied, accept any
	// non-empty ID"; a non-nil (possibly empty) set means filter to it.
	var known map[core.UserID]bool
	if len(users) > 0 {
		known = make(map[core.UserID]bool, len(users))
		for _, u := range users {
			if u.ID == "" {
				continue
			}
			if u.DisabledAt != nil && !u.DisabledAt.After(now) {
				continue // disabled at or before now: not active-eligible
			}
			known[u.ID] = true
		}
	}
	eligible := func(id core.UserID) bool {
		return id != "" && (known == nil || known[id])
	}

	active := make(map[core.UserID]struct{})
	convCounts := make(map[core.ConversationID]int)
	last24h := 0
	for _, m := range msgs {
		if m.ConversationID != "" {
			convCounts[m.ConversationID]++
		}
		if inLast24h(m.CreatedAt, now) {
			last24h++
			if eligible(m.SenderID) {
				active[m.SenderID] = struct{}{}
			}
		}
	}
	for id, p := range presence {
		if eligible(id) && inLast24h(p.LastSeen, now) {
			active[id] = struct{}{}
		}
	}

	var storage int64
	for _, f := range files {
		if f.Size > 0 {
			storage += f.Size
		}
	}

	top := make([]ConvCount, 0, len(convCounts))
	for id, n := range convCounts {
		top = append(top, ConvCount{ConversationID: id, Count: n})
	}
	slices.SortFunc(top, func(a, b ConvCount) int {
		if a.Count != b.Count {
			return cmp.Compare(b.Count, a.Count) // count descending
		}
		return cmp.Compare(string(a.ConversationID), string(b.ConversationID))
	})
	if len(top) > TopConversationLimit {
		top = top[:TopConversationLimit]
	}

	return Snapshot{
		MessagesTotal:      len(msgs),
		MessagesLast24h:    last24h,
		ActiveUsers24h:     len(active),
		FilesTotal:         len(files),
		StorageBytesApprox: storage,
		TopConversations:   top,
		GeneratedAt:        now,
	}
}

// DailyCounts returns per-day message counts keyed by UTC calendar date
// ("2006-01-02") for the days UTC days ending on now's UTC date,
// inclusive: exactly days keys, zero-filled for days with no messages, so
// callers can chart a contiguous series without gap handling.
//
// A message counts toward its CreatedAt's UTC date when that instant lies
// within [start of the earliest returned day, now]: a message exactly at
// the window's first midnight counts, messages before the window and
// messages after now do not. Days <= 0 returns an empty (non-nil) map.
// The returned map is never nil.
func DailyCounts(msgs []core.Message, days int, now time.Time) map[string]int {
	out := make(map[string]int)
	if days <= 0 {
		return out
	}
	nowUTC := now.UTC()
	today := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC)
	start := today.AddDate(0, 0, -(days - 1))
	for d := start; !d.After(today); d = d.AddDate(0, 0, 1) {
		out[d.Format(dateLayout)] = 0
	}
	for _, m := range msgs {
		if m.CreatedAt.IsZero() || m.CreatedAt.After(now) || m.CreatedAt.Before(start) {
			continue
		}
		key := m.CreatedAt.UTC().Format(dateLayout)
		if _, ok := out[key]; ok {
			out[key]++
		}
	}
	return out
}

// HelpsAdminAudit counts audit events by Action (verbatim, case-sensitive;
// the empty action is skipped). It reads no other AuditEvent field, so
// actor IDs, targets, and details never enter the result. The returned
// map is never nil; empty input yields an empty map.
func HelpsAdminAudit(events []core.AuditEvent) map[string]int {
	out := make(map[string]int)
	for _, e := range events {
		if e.Action == "" {
			continue
		}
		out[e.Action]++
	}
	return out
}
