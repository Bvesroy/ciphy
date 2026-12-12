// Column lists (in scan order) for the SQLite store.
//
// All DDL lives in migrations.go (schemaV1, applied by migrate at open);
// this file intentionally contains no CREATE statements — a second copy
// of the schema here is exactly the duplicate-DDL drift migrations.go
// exists to prevent. What lives here is the sqlite_store.go side of the
// contract: which columns are scanned, in which order. If a migration
// adds a column, update the matching list below (and the scan func).
//
// Encoding conventions (shared with migrations.go's header):
//   - Times: TEXT, UTC, fixed-width "2006-01-02T15:04:05.000000000Z"
//     (RFC3339 with always-9-digit fraction, so lexicographic order ==
//     chronological order in SQL ORDER BY / range comparisons — plain
//     RFC3339Nano trims trailing zeros and breaks that). Nullable times
//     (*time.Time) are SQL NULL when absent; a zero time.Time is encoded
//     as ” only in NOT NULL columns that always receive a real instant
//     from sqlite_store.go's constructors (created_at etc. are defaulted
//     to now before insert), never as a stored "absent" marker for
//     pointer fields.
//   - Booleans: INTEGER 0/1.
//   - JSON columns: TEXT holding a JSON array/object; '[]' / '{}' when
//     empty (file_ids, mentions, wrapped_keys, received_chunks, events).
//   - Tables/columns are exactly schemaV1's: conversation_members (not
//     "members"), message_reactions, read_positions (no updated_at),
//     audit_events, blocks(blocker_user_id, blocked_user_id) with no
//     created_at, and no file_chunks table — chunk presence is the
//     received_chunks JSON list on files.
package store

// Scan-order column lists. msgCols/fileCols are reused (via
// prefixedMsgCols) for aliased joins in SearchMessages/ListEntries.
const (
	userCols = `id, username, display_name, role, password_hash, created_at, disabled_at, guest, guest_expires_at, no_password, connect_salt, connect_verifier`

	deviceCols = `id, user_id, name, x25519_public_key, ed25519_public_key, created_at, revoked_at`

	convCols = `id, kind, name, owner_id, public, e2ee, created_at, updated_at, code_protected, code_salt, code_verifier`

	// conversation_members columns scanned per member (conversation_id
	// is the query predicate, not scanned).
	memberCols = `user_id, role, joined_at, banned, muted`

	msgCols = `id, conversation_id, sender_id, client_msg_id, seq, kind, body, encrypted,
		wrapped_keys, reply_to, forwarded_from, file_ids, mentions, pinned,
		scheduled_for, edited_at, deleted_at, created_at`

	fileCols = `id, owner_id, conversation_id, name, size, original_size, sha256, mime,
		chunk_size, chunks, received_chunks, encrypted, complete, downloads, expires_at, created_at, updated_at`

	inviteCols = `code, conversation_id, created_by, max_uses, uses, expires_at, created_at`

	reportCols = `id, reporter_id, target_type, target_id, reason, status, created_at`

	webhookCols = `id, owner_id, url, events, secret, active, created_at`
)
