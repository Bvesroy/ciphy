// Versioned, expand-contract schema migrations for the SQLite store.
//
// Ownership / conflict-avoidance contract (read before editing sqlite_store.go
// or schema.go):
//
//   - ALL DDL lives here, in the migration list below. schema.go (if present)
//     should hold only column-name lists / scan-order documentation, never
//     CREATE TABLE statements. sqlite_store.go must NOT create tables; it
//     opens the DB and calls migrate(ctx, db) exactly once at startup. Putting
//     CREATE TABLE in two places is the duplicate-DDL failure this file exists
//     to prevent.
//
//   - Expected constructor for database-expert's sqlite_store.go (the
//     conformance tests in store_test.go are written against it):
//     func NewSQLiteStore(path string) (*SQLiteStore, error)
//     It should sql.Open("sqlite", path) (imports _ "modernc.org/sqlite"),
//     bound the pool (SetMaxOpenConns(1) is the safe default for SQLite
//     writers), call migrate, and be done — no DDL of its own.
//
// Field-encoding conventions sqlite_store.go must follow when scanning:
//
//   - Times: TEXT, RFC3339Nano, UTC. Nullable times (*time.Time) are SQL NULL
//     when absent, never empty string / zero time.
//   - Bools: INTEGER 0/1 NOT NULL DEFAULT 0 (public, e2ee, banned, muted,
//     encrypted, pinned, complete, active, ...).
//   - JSON columns (file_ids, mentions, wrapped_keys, received_chunks,
//     events): TEXT holding a JSON array/object; '[]' / '{}' when empty.
//   - conversations.seq_counter: atomic per-conversation sequence source.
//     Assign Seq inside an immediate transaction:
//     UPDATE conversations SET seq_counter = seq_counter + 1 ...
//     then read it back in the same tx. Never derive Seq from MAX(seq)+1
//     (breaks if the highest message is hard-deleted, and races).
//   - Message dedup key: UNIQUE(conversation_id, sender_id, client_msg_id)
//     via the partial index below (rows with client_msg_id=” are exempt —
//     an empty client ID is never a dedup key).
//
// Expand/contract rules for future versions: migrations are additive only
// (CREATE TABLE/INDEX IF NOT EXISTS, ADD COLUMN with a DEFAULT). Never edit a
// shipped migration, never DROP/RENAME in place; a rename is v(n+1) ADD new
// column + backfill, v(n+2) (later release) drop old. sqlite DDL is
// transactional, so each migration runs in one tx together with its
// schema_version row: a crash mid-migration leaves the old version intact.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// migration is one versioned step. up must be additive-only (see header).
type migration struct {
	version int
	name    string
	up      string // SQL executed in a single transaction
}

// migrations is the ordered migration list. Append-only: never reorder or
// edit a shipped entry; add a new version instead.
var migrations = []migration{
	{version: 1, name: "initial schema", up: schemaV1},
	{version: 2, name: "code rooms: code_protected, code_salt, code_verifier", up: schemaV2},
	{version: 3, name: "identity: guest, guest_expires_at, no_password, connect_salt, connect_verifier", up: schemaV3},
}

// latestVersion is the highest migration version this build knows.
func latestVersion() int {
	if len(migrations) == 0 {
		return 0
	}
	return migrations[len(migrations)-1].version
}

// migrate applies every pending migration in version order. It is idempotent:
// running it on an up-to-date database is a no-op. It refuses to run against
// a database NEWER than this build (downgrade is never attempted silently).
func migrate(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return errors.New("store: migrate: nil db")
	}
	// The version table is bootstrap infrastructure, created outside the
	// versioned list so that "no version row yet" == version 0 (pre-v1).
	if _, err := db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_version (
			version    INTEGER PRIMARY KEY,
			name       TEXT NOT NULL,
			applied_at TEXT NOT NULL
		)`); err != nil {
		return fmt.Errorf("store: migrate: create schema_version: %w", err)
	}

	var current int
	err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_version`).Scan(&current)
	if err != nil {
		return fmt.Errorf("store: migrate: read version: %w", err)
	}
	if current > latestVersion() {
		return fmt.Errorf("store: migrate: database schema v%d is newer than this build (v%d); refusing to open",
			current, latestVersion())
	}

	for _, m := range migrations {
		if m.version <= current {
			continue
		}
		if err := applyMigration(ctx, db, m); err != nil {
			return err
		}
		current = m.version
	}
	return nil
}

func applyMigration(ctx context.Context, db *sql.DB, m migration) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: migrate v%d (%s): begin: %w", m.version, m.name, err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after successful Commit

	if _, err := tx.ExecContext(ctx, m.up); err != nil {
		return fmt.Errorf("store: migrate v%d (%s): apply: %w", m.version, m.name, err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO schema_version (version, name, applied_at) VALUES (?, ?, ?)`,
		m.version, m.name, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return fmt.Errorf("store: migrate v%d (%s): record version: %w", m.version, m.name, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: migrate v%d (%s): commit: %w", m.version, m.name, err)
	}
	return nil
}

// schemaV1 is the full Ciphy schema. Column names are the contract
// sqlite_store.go scans by position/name; schema.go may restate them as
// documentation but must not re-issue this DDL.
const schemaV1 = `
CREATE TABLE IF NOT EXISTS users (
	id            TEXT PRIMARY KEY,
	username      TEXT NOT NULL UNIQUE,
	display_name  TEXT NOT NULL DEFAULT '',
	role          TEXT NOT NULL DEFAULT 'user',
	password_hash TEXT NOT NULL DEFAULT '',
	created_at    TEXT NOT NULL,
	disabled_at   TEXT
);

CREATE TABLE IF NOT EXISTS devices (
	id                TEXT PRIMARY KEY,
	user_id           TEXT NOT NULL REFERENCES users(id),
	name              TEXT NOT NULL DEFAULT '',
	x25519_public_key TEXT NOT NULL DEFAULT '',
	ed25519_public_key TEXT NOT NULL DEFAULT '',
	created_at        TEXT NOT NULL,
	revoked_at        TEXT
);
CREATE INDEX IF NOT EXISTS idx_devices_user ON devices(user_id);

CREATE TABLE IF NOT EXISTS tokens (
	token_hash TEXT PRIMARY KEY,
	user_id    TEXT NOT NULL REFERENCES users(id),
	device_id  TEXT NOT NULL DEFAULT '' REFERENCES devices(id),
	expires_at TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tokens_user ON tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_tokens_device ON tokens(device_id);

CREATE TABLE IF NOT EXISTS conversations (
	id          TEXT PRIMARY KEY,
	kind        TEXT NOT NULL DEFAULT 'group',
	name        TEXT NOT NULL DEFAULT '',
	owner_id    TEXT NOT NULL DEFAULT '' REFERENCES users(id),
	public      INTEGER NOT NULL DEFAULT 0,
	e2ee        INTEGER NOT NULL DEFAULT 0,
	seq_counter INTEGER NOT NULL DEFAULT 0,
	created_at  TEXT NOT NULL,
	updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS conversation_members (
	conversation_id TEXT NOT NULL REFERENCES conversations(id),
	user_id         TEXT NOT NULL REFERENCES users(id),
	role            TEXT NOT NULL DEFAULT 'member',
	joined_at       TEXT NOT NULL,
	banned          INTEGER NOT NULL DEFAULT 0,
	muted           INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (conversation_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_members_user ON conversation_members(user_id);

CREATE TABLE IF NOT EXISTS messages (
	id             TEXT PRIMARY KEY,
	conversation_id TEXT NOT NULL REFERENCES conversations(id),
	sender_id      TEXT NOT NULL REFERENCES users(id),
	client_msg_id  TEXT NOT NULL DEFAULT '',
	seq            INTEGER NOT NULL,
	kind           TEXT NOT NULL DEFAULT 'text',
	body           TEXT NOT NULL DEFAULT '',
	encrypted      INTEGER NOT NULL DEFAULT 0,
	wrapped_keys   TEXT NOT NULL DEFAULT '{}',
	reply_to       TEXT NOT NULL DEFAULT '',
	forwarded_from TEXT NOT NULL DEFAULT '',
	file_ids       TEXT NOT NULL DEFAULT '[]',
	mentions       TEXT NOT NULL DEFAULT '[]',
	pinned         INTEGER NOT NULL DEFAULT 0,
	scheduled_for  TEXT,
	edited_at      TEXT,
	deleted_at     TEXT,
	created_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_conv_seq ON messages(conversation_id, seq);
CREATE INDEX IF NOT EXISTS idx_messages_sender ON messages(sender_id);
CREATE INDEX IF NOT EXISTS idx_messages_scheduled ON messages(scheduled_for);
-- Exactly-once insertion key. Partial: empty client_msg_id never dedups.
CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_dedup
	ON messages(conversation_id, sender_id, client_msg_id)
	WHERE client_msg_id <> '';
CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_conv_seq_unique
	ON messages(conversation_id, seq);

CREATE TABLE IF NOT EXISTS message_reactions (
	message_id TEXT NOT NULL REFERENCES messages(id),
	user_id    TEXT NOT NULL REFERENCES users(id),
	emoji      TEXT NOT NULL,
	PRIMARY KEY (message_id, user_id, emoji)
);

CREATE TABLE IF NOT EXISTS read_positions (
	user_id         TEXT NOT NULL REFERENCES users(id),
	conversation_id TEXT NOT NULL REFERENCES conversations(id),
	seq             INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (user_id, conversation_id)
);

CREATE TABLE IF NOT EXISTS saved_entries (
	user_id    TEXT NOT NULL REFERENCES users(id),
	message_id TEXT NOT NULL REFERENCES messages(id),
	kind       TEXT NOT NULL,
	created_at TEXT NOT NULL,
	PRIMARY KEY (user_id, message_id, kind)
);

CREATE TABLE IF NOT EXISTS files (
	id              TEXT PRIMARY KEY,
	owner_id        TEXT NOT NULL REFERENCES users(id),
	conversation_id TEXT NOT NULL DEFAULT '',
	name            TEXT NOT NULL DEFAULT '',
	size            INTEGER NOT NULL DEFAULT 0,
	original_size   INTEGER NOT NULL DEFAULT 0,
	sha256          TEXT NOT NULL DEFAULT '',
	mime            TEXT NOT NULL DEFAULT '',
	chunk_size      INTEGER NOT NULL DEFAULT 0,
	chunks          INTEGER NOT NULL DEFAULT 0,
	received_chunks TEXT NOT NULL DEFAULT '[]',
	encrypted       INTEGER NOT NULL DEFAULT 0,
	complete        INTEGER NOT NULL DEFAULT 0,
	downloads       INTEGER NOT NULL DEFAULT 0,
	expires_at      TEXT,
	created_at      TEXT NOT NULL,
	updated_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_files_owner ON files(owner_id);

CREATE TABLE IF NOT EXISTS invites (
	code             TEXT PRIMARY KEY,
	conversation_id  TEXT NOT NULL REFERENCES conversations(id),
	created_by       TEXT NOT NULL DEFAULT '',
	max_uses         INTEGER NOT NULL DEFAULT 0,
	uses             INTEGER NOT NULL DEFAULT 0,
	expires_at       TEXT,
	created_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS blocks (
	blocker_user_id TEXT NOT NULL REFERENCES users(id),
	blocked_user_id TEXT NOT NULL REFERENCES users(id),
	PRIMARY KEY (blocker_user_id, blocked_user_id)
);

CREATE TABLE IF NOT EXISTS reports (
	id          TEXT PRIMARY KEY,
	reporter_id TEXT NOT NULL DEFAULT '',
	target_type TEXT NOT NULL DEFAULT '',
	target_id   TEXT NOT NULL DEFAULT '',
	reason      TEXT NOT NULL DEFAULT '',
	status      TEXT NOT NULL DEFAULT 'open',
	created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
	id         TEXT PRIMARY KEY,
	actor_id   TEXT NOT NULL DEFAULT '',
	action     TEXT NOT NULL DEFAULT '',
	target     TEXT NOT NULL DEFAULT '',
	details    TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS presence (
	user_id   TEXT PRIMARY KEY,
	status    TEXT NOT NULL DEFAULT 'offline',
	last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhooks (
	id         TEXT PRIMARY KEY,
	owner_id   TEXT NOT NULL DEFAULT '',
	url        TEXT NOT NULL DEFAULT '',
	events     TEXT NOT NULL DEFAULT '[]',
	secret     TEXT NOT NULL DEFAULT '',
	active     INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_webhooks_owner ON webhooks(owner_id);
`

// schemaV2 adds code-room columns to conversations (additive only, per the
// expand/contract rules in the package header). Existing rows get
// code_protected=0 and empty salt/verifier, i.e. not code-protected.
const schemaV2 = `
ALTER TABLE conversations ADD COLUMN code_protected INTEGER NOT NULL DEFAULT 0;
ALTER TABLE conversations ADD COLUMN code_salt TEXT NOT NULL DEFAULT '';
ALTER TABLE conversations ADD COLUMN code_verifier TEXT NOT NULL DEFAULT '';
`

// schemaV3 adds identity columns to users (additive only). guest_expires_at
// is nullable TEXT in the fixed-width RFC3339Nano encoding used for every
// other time column (see schema.go), so NULL means "no expiry" and string
// comparison is chronological. Existing rows are password accounts:
// guest=0, no_password=0, empty connect salt/verifier.
const schemaV3 = `
ALTER TABLE users ADD COLUMN guest INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN guest_expires_at TEXT;
ALTER TABLE users ADD COLUMN no_password INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN connect_salt TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN connect_verifier TEXT NOT NULL DEFAULT '';
`
