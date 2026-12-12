// SQLite implementation of Store (database/sql + modernc.org/sqlite).
//
// Concurrency: a single *sql.DB capped at one open connection. That
// serializes all access through the pool, makes multi-statement
// transactions (message Seq assignment, invite consumption) race-free
// without lock-retry logic, and keeps PRAGMA settings (journal_mode is
// per-file; busy_timeout/synchronous are per-connection) valid for the
// handle's lifetime. Thread-safe for concurrent goroutine use.
//
// Schema: all DDL lives in migrations.go (schemaV1); OpenSQLite runs
// migrate(ctx, db) and creates no tables itself. Column lists live in
// schema.go. PRAGMA foreign_keys is deliberately left OFF (SQLite
// default) even though schemaV1 declares REFERENCES: the in-memory
// store (the reference semantics — see memory_store.go) applies no
// parent-existence checks on most writes, and server-layer validation
// owns membership/permission rules. Enabling FK enforcement here would
// make the two stores observably diverge for not-yet-seeded parents.
//
// Semantics mirror MemoryStore exactly (store_test.go is the shared
// conformance suite): normalized usernames, ErrExpired for expired
// tokens/invites, ListMessages newest-first (Seq DESC, not re-sorted),
// revoked devices hidden from lists but still gettable, monotonic
// MarkRead, search scoped to non-banned memberships, saved-entry kind
// validation, idempotent DeleteWebhook/RemoveReaction/UnsaveEntry, and
// Update* preserving store-managed fields (Seq, CreatedAt, Reactions,
// ClientMsgID) while reflecting the stored record back into *struct.
//
// All queries are parameterized; the only string-built SQL is constant
// column lists and LIKE patterns whose user content is escaped and bound.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // driver name "sqlite"

	"github.com/Bvesroy/ciphy/internal/core"
)

// SQLiteStore is the production Store implementation.
type SQLiteStore struct {
	db *sql.DB
}

var _ Store = (*SQLiteStore)(nil)

// NewSQLiteStore opens the SQLite store at path (the constructor the
// conformance suite in store_test.go is written against). Equivalent to
// OpenSQLite with a background context.
func NewSQLiteStore(path string) (*SQLiteStore, error) {
	return OpenSQLite(context.Background(), path)
}

// OpenSQLite opens (creating if needed) the SQLite database at path,
// applies PRAGMAs (WAL), and runs migrate (migrations.go). It creates no
// tables itself — all DDL is versioned in migrations.go. path may be a
// filesystem path, ":memory:", or a "file:..." DSN understood by
// modernc.org/sqlite.
func OpenSQLite(ctx context.Context, path string) (*SQLiteStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: empty database path", core.ErrValidation)
	}
	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		if dir := filepath.Dir(path); dir != "." && dir != "" {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return nil, fmt.Errorf("open sqlite: create dir: %w", err)
			}
		}
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	fail := func(err error) (*SQLiteStore, error) {
		_ = db.Close()
		return nil, err
	}

	if err := db.PingContext(ctx); err != nil {
		return fail(fmt.Errorf("open sqlite: ping: %w", err))
	}
	// NOTE: foreign_keys intentionally not enabled — see package comment.
	for _, pragma := range []string{
		`PRAGMA journal_mode=WAL`,
		`PRAGMA synchronous=NORMAL`,
		`PRAGMA busy_timeout=5000`,
	} {
		if _, err := db.ExecContext(ctx, pragma); err != nil {
			return fail(fmt.Errorf("open sqlite: %s: %w", pragma, err))
		}
	}

	if err := migrate(ctx, db); err != nil {
		return fail(fmt.Errorf("open sqlite: migrate: %w", err))
	}
	return &SQLiteStore{db: db}, nil
}

// Close closes the underlying database handle.
func (s *SQLiteStore) Close() error {
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

// ---------------------------------------------------------------------------
// Helpers (sqlite-prefixed: memory_store.go defines nowUTC/notFound/normLimit
// in this package, and sqlite_store.go must not redeclare them)
// ---------------------------------------------------------------------------

// sqliteQuerier is satisfied by both *sql.DB and *sql.Tx.
type sqliteQuerier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type sqliteScanner interface {
	Scan(dest ...any) error
}

func sqliteNow() time.Time { return time.Now().UTC() }

// sqliteTimeLayout is fixed-width UTC RFC3339: lexicographic order equals
// chronological order, which TEXT-column ORDER BY / <= comparisons need.
const sqliteTimeLayout = "2006-01-02T15:04:05.000000000Z"

func sqliteFmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(sqliteTimeLayout)
}

func sqliteFmtTimePtr(p *time.Time) sql.NullString {
	if p == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: sqliteFmtTime(*p), Valid: true}
}

func sqliteParseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

func sqliteParseTimePtr(v sql.NullString) *time.Time {
	if !v.Valid || v.String == "" {
		return nil
	}
	t := sqliteParseTime(v.String)
	return &t
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// JSON column marshaling per migrations.go convention: '[]' / '{}' when
// empty (never SQL NULL, never the literal "null").
func marshalSliceJSON[T any](v []T) string {
	if v == nil {
		return "[]"
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func marshalMapJSON[K comparable, V any](v map[K]V) string {
	if v == nil {
		return "{}"
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func unmarshalJSONVal(s string, dst any) error {
	if strings.TrimSpace(s) == "" || s == "null" {
		return nil
	}
	return json.Unmarshal([]byte(s), dst)
}

func sqliteLimit(limit, def int) int {
	if limit <= 0 {
		return def
	}
	return limit
}

func sqliteNotFound(what string, id any) error {
	return fmt.Errorf("%s %v: %w", what, id, core.ErrNotFound)
}

func sqliteValidation(format string, args ...any) error {
	return fmt.Errorf("%w: %s", core.ErrValidation, fmt.Sprintf(format, args...))
}

// mapConstraintErr converts SQLite uniqueness violations to ErrConflict.
func mapConstraintErr(err error) error {
	if err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed") {
		return fmt.Errorf("%w: %w", core.ErrConflict, err)
	}
	return err
}

func sqliteRowsAffected(res sql.Result, err error) (int64, error) {
	if err != nil {
		return 0, mapConstraintErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return n, nil
}

// escapeLike escapes a literal for use in a LIKE pattern with ESCAPE '\'.
func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// prefixedMsgCols builds "m.id, m.conversation_id, ..." from msgCols.
func prefixedMsgCols(prefix string) string {
	parts := strings.FieldsFunc(msgCols, func(r rune) bool { return r == ',' || r == '\n' || r == '\t' || r == ' ' })
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, prefix+"."+p)
		}
	}
	return strings.Join(out, ", ")
}

// ---------------------------------------------------------------------------
// Users & auth
// ---------------------------------------------------------------------------

func scanUser(sc sqliteScanner) (*core.User, error) {
	var u core.User
	var created string
	var disabled, guestExpires sql.NullString
	var guest, noPassword int
	if err := sc.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Role, &u.PasswordHash, &created, &disabled,
		&guest, &guestExpires, &noPassword, &u.ConnectSalt, &u.ConnectVerifier); err != nil {
		return nil, err
	}
	u.CreatedAt = sqliteParseTime(created)
	u.DisabledAt = sqliteParseTimePtr(disabled)
	u.Guest = guest != 0
	u.GuestExpiresAt = sqliteParseTimePtr(guestExpires)
	u.NoPassword = noPassword != 0
	return &u, nil
}

func (s *SQLiteStore) CreateUser(ctx context.Context, u *core.User) error {
	if u == nil {
		return sqliteValidation("create user: nil user")
	}
	u.Username = core.NormalizeUsername(u.Username)
	if u.Username == "" {
		return sqliteValidation("create user: empty username")
	}
	if u.ID == "" {
		u.ID = core.UserID(core.NewID())
	}
	if u.Role == "" {
		u.Role = "user"
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = sqliteNow()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO users (id, username, display_name, role, password_hash, created_at, disabled_at,
			guest, guest_expires_at, no_password, connect_salt, connect_verifier)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.Username, u.DisplayName, u.Role, u.PasswordHash, sqliteFmtTime(u.CreatedAt), sqliteFmtTimePtr(u.DisabledAt),
		boolInt(u.Guest), sqliteFmtTimePtr(u.GuestExpiresAt), boolInt(u.NoPassword), u.ConnectSalt, u.ConnectVerifier)
	return mapConstraintErr(err)
}

func (s *SQLiteStore) GetUserByUsername(ctx context.Context, username string) (*core.User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx,
		`SELECT `+userCols+` FROM users WHERE username = ?`, core.NormalizeUsername(username)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sqliteNotFound("user", username)
	}
	if err != nil {
		return nil, err
	}
	return u, nil
}

func (s *SQLiteStore) GetUserByID(ctx context.Context, id core.UserID) (*core.User, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sqliteNotFound("user", id)
	}
	if err != nil {
		return nil, err
	}
	return u, nil
}

func (s *SQLiteStore) SearchUsers(ctx context.Context, query string, limit int) ([]core.User, error) {
	pattern := "%" + escapeLike(strings.TrimSpace(query)) + "%"
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+userCols+` FROM users
		 WHERE username LIKE ? ESCAPE '\' OR display_name LIKE ? ESCAPE '\'
		 ORDER BY username ASC, id ASC LIMIT ?`,
		pattern, pattern, sqliteLimit(limit, 100))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []core.User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) SetUserDisabled(ctx context.Context, id core.UserID, disabled bool) error {
	var v sql.NullString
	if disabled {
		v = sqliteFmtTimePtr(func() *time.Time { t := sqliteNow(); return &t }())
	}
	res, err := s.db.ExecContext(ctx, `UPDATE users SET disabled_at = ? WHERE id = ?`, v, id)
	n, err := sqliteRowsAffected(res, err)
	if err != nil {
		return err
	}
	if n == 0 {
		return sqliteNotFound("user", id)
	}
	return nil
}

func (s *SQLiteStore) SetUserRole(ctx context.Context, id core.UserID, role string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET role = ? WHERE id = ?`, role, id)
	n, err := sqliteRowsAffected(res, err)
	if err != nil {
		return err
	}
	if n == 0 {
		return sqliteNotFound("user", id)
	}
	return nil
}

// ListExpiredGuests returns non-disabled guests expired before now, oldest
// expiry first. guest_expires_at uses the fixed-width time encoding, so the
// < comparison is chronological.
func (s *SQLiteStore) ListExpiredGuests(ctx context.Context, now time.Time) ([]core.User, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+userCols+` FROM users
		 WHERE guest = 1 AND guest_expires_at IS NOT NULL AND guest_expires_at < ? AND disabled_at IS NULL
		 ORDER BY guest_expires_at ASC, id ASC`, sqliteFmtTime(now))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []core.User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

// TombstoneUser disables the user (preserving an existing disabled_at),
// revokes its tokens and non-revoked devices, deletes its presence row, and
// removes all conversation memberships — in one transaction. Messages are
// deliberately kept. A missing user is ErrNotFound; re-tombstoning an
// existing (already disabled) user is a no-op success.
func (s *SQLiteStore) TombstoneUser(ctx context.Context, userID core.UserID) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id = ?`, userID).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		return sqliteNotFound("user", userID)
	}
	now := sqliteFmtTime(sqliteNow())
	for _, stmt := range []struct {
		query string
		args  []any
	}{
		{`UPDATE users SET disabled_at = COALESCE(disabled_at, ?) WHERE id = ?`, []any{now, userID}},
		{`DELETE FROM tokens WHERE user_id = ?`, []any{userID}},
		{`UPDATE devices SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`, []any{now, userID}},
		{`DELETE FROM presence WHERE user_id = ?`, []any{userID}},
		{`DELETE FROM conversation_members WHERE user_id = ?`, []any{userID}},
	} {
		if _, err := tx.ExecContext(ctx, stmt.query, stmt.args...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ---------------------------------------------------------------------------
// Devices
// ---------------------------------------------------------------------------

func scanDevice(sc sqliteScanner) (*core.Device, error) {
	var d core.Device
	var created string
	var revoked sql.NullString
	if err := sc.Scan(&d.ID, &d.UserID, &d.Name, &d.X25519PublicKey, &d.Ed25519PublicKey, &created, &revoked); err != nil {
		return nil, err
	}
	d.CreatedAt = sqliteParseTime(created)
	d.RevokedAt = sqliteParseTimePtr(revoked)
	return &d, nil
}

func (s *SQLiteStore) CreateDevice(ctx context.Context, d *core.Device) error {
	if d == nil {
		return sqliteValidation("create device: nil device")
	}
	if d.ID == "" {
		d.ID = core.DeviceID(core.NewID())
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = sqliteNow()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO devices (id, user_id, name, x25519_public_key, ed25519_public_key, created_at, revoked_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		d.ID, d.UserID, d.Name, d.X25519PublicKey, d.Ed25519PublicKey, sqliteFmtTime(d.CreatedAt), sqliteFmtTimePtr(d.RevokedAt))
	return mapConstraintErr(err)
}

func (s *SQLiteStore) GetDevice(ctx context.Context, id core.DeviceID) (*core.Device, error) {
	d, err := scanDevice(s.db.QueryRowContext(ctx, `SELECT `+deviceCols+` FROM devices WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sqliteNotFound("device", id)
	}
	if err != nil {
		return nil, err
	}
	return d, nil
}

func (s *SQLiteStore) ListDevicesByUser(ctx context.Context, userID core.UserID) ([]core.Device, error) {
	// Revoked devices are hidden from the list (row remains gettable).
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+deviceCols+` FROM devices WHERE user_id = ? AND revoked_at IS NULL ORDER BY created_at ASC, id ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []core.Device{}
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) RevokeDevice(ctx context.Context, id core.DeviceID) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE devices SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, sqliteFmtTime(sqliteNow()), id)
	n, err := sqliteRowsAffected(res, err)
	if err != nil {
		return err
	}
	if n == 0 {
		// Already revoked (row exists) is success; missing row is not.
		var count int
		err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices WHERE id = ?`, id).Scan(&count)
		if err != nil {
			return err
		}
		if count == 0 {
			return sqliteNotFound("device", id)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Tokens (hashes only; hashing is the caller's job)
// ---------------------------------------------------------------------------

func (s *SQLiteStore) CreateToken(ctx context.Context, userID core.UserID, deviceID core.DeviceID, tokenHash string, expiresAt time.Time) error {
	if tokenHash == "" {
		return sqliteValidation("create token: empty hash")
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO tokens (token_hash, user_id, device_id, expires_at, created_at) VALUES (?, ?, ?, ?, ?)`,
		tokenHash, userID, deviceID, sqliteFmtTime(expiresAt), sqliteFmtTime(sqliteNow()))
	return mapConstraintErr(err)
}

func (s *SQLiteStore) GetToken(ctx context.Context, tokenHash string) (core.UserID, core.DeviceID, time.Time, error) {
	var userID, deviceID, expires string
	err := s.db.QueryRowContext(ctx,
		`SELECT user_id, device_id, expires_at FROM tokens WHERE token_hash = ?`, tokenHash).
		Scan(&userID, &deviceID, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", time.Time{}, sqliteNotFound("token", tokenHash)
	}
	if err != nil {
		return "", "", time.Time{}, err
	}
	exp := sqliteParseTime(expires)
	if !exp.IsZero() && !exp.After(sqliteNow()) {
		return "", "", time.Time{}, fmt.Errorf("token expired: %w", core.ErrExpired)
	}
	return core.UserID(userID), core.DeviceID(deviceID), exp, nil
}

func (s *SQLiteStore) RevokeToken(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM tokens WHERE token_hash = ?`, tokenHash)
	return err
}

func (s *SQLiteStore) RevokeUserTokens(ctx context.Context, userID core.UserID) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM tokens WHERE user_id = ?`, userID)
	return err
}

func (s *SQLiteStore) RevokeDeviceTokens(ctx context.Context, deviceID core.DeviceID) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM tokens WHERE device_id = ?`, deviceID)
	return err
}

// ---------------------------------------------------------------------------
// Conversations & members
// ---------------------------------------------------------------------------

func scanConversation(sc sqliteScanner) (*core.Conversation, error) {
	var c core.Conversation
	var pub, e2ee, codeProtected int
	var created, updated string
	if err := sc.Scan(&c.ID, &c.Kind, &c.Name, &c.OwnerID, &pub, &e2ee, &created, &updated, &codeProtected, &c.CodeSalt, &c.CodeVerifier); err != nil {
		return nil, err
	}
	c.Public = pub != 0
	c.E2EE = e2ee != 0
	c.CodeProtected = codeProtected != 0
	c.CreatedAt = sqliteParseTime(created)
	c.UpdatedAt = sqliteParseTime(updated)
	return &c, nil
}

func scanMember(sc sqliteScanner) (core.Member, error) {
	var m core.Member
	var joined string
	var banned, muted int
	if err := sc.Scan(&m.UserID, &m.Role, &joined, &banned, &muted); err != nil {
		return m, err
	}
	m.JoinedAt = sqliteParseTime(joined)
	m.Banned = banned != 0
	m.Muted = muted != 0
	return m, nil
}

func (s *SQLiteStore) attachMembers(ctx context.Context, q sqliteQuerier, c *core.Conversation) error {
	// rowid order == insertion order, matching the memory store's slices.
	rows, err := q.QueryContext(ctx,
		`SELECT `+memberCols+` FROM conversation_members WHERE conversation_id = ? ORDER BY rowid ASC`, c.ID)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	var members []core.Member
	for rows.Next() {
		m, err := scanMember(rows)
		if err != nil {
			return err
		}
		members = append(members, m)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	c.Members = members
	return nil
}

func (s *SQLiteStore) attachMembersAll(ctx context.Context, q sqliteQuerier, convs []core.Conversation) error {
	for i := range convs {
		if err := s.attachMembers(ctx, q, &convs[i]); err != nil {
			return err
		}
	}
	return nil
}

// dedupeMembers mirrors MemoryStore.CreateConversation: first occurrence
// wins, missing JoinedAt defaults to now, and a named owner who is not
// listed is prepended as owner member.
func dedupeMembers(c *core.Conversation) []core.Member {
	seen := make(map[core.UserID]bool, len(c.Members))
	members := make([]core.Member, 0, len(c.Members))
	for _, m := range c.Members {
		if seen[m.UserID] {
			continue
		}
		seen[m.UserID] = true
		if m.JoinedAt.IsZero() {
			m.JoinedAt = sqliteNow()
		}
		members = append(members, m)
	}
	if c.OwnerID != "" && !seen[c.OwnerID] {
		members = append([]core.Member{{
			UserID: c.OwnerID, Role: core.RoleOwner, JoinedAt: sqliteNow(),
		}}, members...)
	}
	return members
}

func insertMembers(ctx context.Context, tx *sql.Tx, convID core.ConversationID, members []core.Member) error {
	for _, m := range members {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO conversation_members (conversation_id, user_id, role, joined_at, banned, muted)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			convID, m.UserID, m.Role, sqliteFmtTime(m.JoinedAt), boolInt(m.Banned), boolInt(m.Muted)); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLiteStore) CreateConversation(ctx context.Context, c *core.Conversation) error {
	if c == nil {
		return sqliteValidation("create conversation: nil conversation")
	}
	if c.ID == "" {
		c.ID = core.ConversationID(core.NewID())
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = sqliteNow()
	}
	if c.UpdatedAt.IsZero() {
		c.UpdatedAt = c.CreatedAt
	}
	members := dedupeMembers(c)
	c.Members = members

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // already committed on success paths

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO conversations (id, kind, name, owner_id, public, e2ee, created_at, updated_at, code_protected, code_salt, code_verifier)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.Kind, c.Name, c.OwnerID, boolInt(c.Public), boolInt(c.E2EE), sqliteFmtTime(c.CreatedAt), sqliteFmtTime(c.UpdatedAt), boolInt(c.CodeProtected), c.CodeSalt, c.CodeVerifier); err != nil {
		return mapConstraintErr(err)
	}
	if err := insertMembers(ctx, tx, c.ID, members); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) GetConversation(ctx context.Context, id core.ConversationID) (*core.Conversation, error) {
	c, err := scanConversation(s.db.QueryRowContext(ctx, `SELECT `+convCols+` FROM conversations WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sqliteNotFound("conversation", id)
	}
	if err != nil {
		return nil, err
	}
	if err := s.attachMembers(ctx, s.db, c); err != nil {
		return nil, err
	}
	return c, nil
}

func (s *SQLiteStore) ListConversationsByUser(ctx context.Context, userID core.UserID) ([]core.Conversation, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT c.id, c.kind, c.name, c.owner_id, c.public, c.e2ee, c.created_at, c.updated_at, c.code_protected, c.code_salt, c.code_verifier
		 FROM conversations c JOIN conversation_members m ON m.conversation_id = c.id
		 WHERE m.user_id = ? ORDER BY c.updated_at DESC, c.id ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []core.Conversation{}
	for rows.Next() {
		c, err := scanConversation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.attachMembersAll(ctx, s.db, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *SQLiteStore) ListPublicConversations(ctx context.Context, limit int) ([]core.Conversation, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+convCols+` FROM conversations WHERE public = 1 ORDER BY created_at ASC, id ASC LIMIT ?`,
		sqliteLimit(limit, 100))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []core.Conversation{}
	for rows.Next() {
		c, err := scanConversation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.attachMembersAll(ctx, s.db, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *SQLiteStore) UpdateConversation(ctx context.Context, c *core.Conversation) error {
	if c == nil {
		return sqliteValidation("update conversation: nil conversation")
	}
	if c.UpdatedAt.IsZero() {
		c.UpdatedAt = sqliteNow()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	res, err := tx.ExecContext(ctx,
		`UPDATE conversations SET kind = ?, name = ?, owner_id = ?, public = ?, e2ee = ?, updated_at = ?, code_protected = ?, code_salt = ?, code_verifier = ?
		 WHERE id = ?`,
		c.Kind, c.Name, c.OwnerID, boolInt(c.Public), boolInt(c.E2EE), sqliteFmtTime(c.UpdatedAt), boolInt(c.CodeProtected), c.CodeSalt, c.CodeVerifier, c.ID)
	n, err := sqliteRowsAffected(res, err)
	if err != nil {
		return err
	}
	if n == 0 {
		return sqliteNotFound("conversation", c.ID)
	}
	// Only a non-nil Members slice replaces membership (memory semantics);
	// nil leaves membership untouched. Replacement dedupes by user,
	// first occurrence wins, fields stored as supplied.
	if c.Members != nil {
		if _, err := tx.ExecContext(ctx, `DELETE FROM conversation_members WHERE conversation_id = ?`, c.ID); err != nil {
			return err
		}
		seen := map[core.UserID]bool{}
		deduped := make([]core.Member, 0, len(c.Members))
		for _, m := range c.Members {
			if seen[m.UserID] {
				continue
			}
			seen[m.UserID] = true
			deduped = append(deduped, m)
		}
		if err := insertMembers(ctx, tx, c.ID, deduped); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// Reflect the stored record (incl. preserved members) back into *c.
	got, err := s.GetConversation(ctx, c.ID)
	if err != nil {
		return err
	}
	*c = *got
	return nil
}

func (s *SQLiteStore) conversationExists(ctx context.Context, q sqliteQuerier, id core.ConversationID) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM conversations WHERE id = ?`, id).Scan(&n)
	return n > 0, err
}

func (s *SQLiteStore) AddMember(ctx context.Context, convID core.ConversationID, m core.Member) error {
	exists, err := s.conversationExists(ctx, s.db, convID)
	if err != nil {
		return err
	}
	if !exists {
		return sqliteNotFound("conversation", convID)
	}
	joined := m.JoinedAt
	if joined.IsZero() {
		joined = sqliteNow()
	}
	// Upsert: an existing member keeps its original JoinedAt (memory
	// semantics) unless the supplied member carries a new one.
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO conversation_members (conversation_id, user_id, role, joined_at, banned, muted)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(conversation_id, user_id) DO UPDATE SET
		   role = excluded.role, banned = excluded.banned, muted = excluded.muted,
		   joined_at = CASE WHEN excluded.joined_at = '' THEN conversation_members.joined_at
		                    ELSE excluded.joined_at END`,
		convID, m.UserID, m.Role, sqliteFmtTime(joined), boolInt(m.Banned), boolInt(m.Muted))
	return err
}

func (s *SQLiteStore) RemoveMember(ctx context.Context, convID core.ConversationID, userID core.UserID) error {
	exists, err := s.conversationExists(ctx, s.db, convID)
	if err != nil {
		return err
	}
	if !exists {
		return sqliteNotFound("conversation", convID)
	}
	// Removing a non-member is a silent success (memory semantics).
	_, err = s.db.ExecContext(ctx,
		`DELETE FROM conversation_members WHERE conversation_id = ? AND user_id = ?`, convID, userID)
	return err
}

func (s *SQLiteStore) SetMemberRole(ctx context.Context, convID core.ConversationID, userID core.UserID, role string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE conversation_members SET role = ? WHERE conversation_id = ? AND user_id = ?`, role, convID, userID)
	n, err := sqliteRowsAffected(res, err)
	if err != nil {
		return err
	}
	if n == 0 {
		return sqliteNotFound("member", userID)
	}
	return nil
}

func (s *SQLiteStore) SetMemberBanned(ctx context.Context, convID core.ConversationID, userID core.UserID, banned bool) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE conversation_members SET banned = ? WHERE conversation_id = ? AND user_id = ?`, boolInt(banned), convID, userID)
	n, err := sqliteRowsAffected(res, err)
	if err != nil {
		return err
	}
	if n == 0 {
		return sqliteNotFound("member", userID)
	}
	return nil
}

func (s *SQLiteStore) FindDM(ctx context.Context, a, b core.UserID) (*core.Conversation, error) {
	if a == b {
		return nil, sqliteValidation("find dm: same user both sides")
	}
	c, err := scanConversation(s.db.QueryRowContext(ctx, `
		SELECT `+convCols+` FROM conversations c
		WHERE c.kind = ?
		  AND EXISTS (SELECT 1 FROM conversation_members m1 WHERE m1.conversation_id = c.id AND m1.user_id = ?)
		  AND EXISTS (SELECT 1 FROM conversation_members m2 WHERE m2.conversation_id = c.id AND m2.user_id = ?)
		  AND (SELECT COUNT(*) FROM conversation_members WHERE conversation_id = c.id) = 2
		ORDER BY c.created_at ASC, c.id ASC LIMIT 1`, core.KindDM, a, b))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sqliteNotFound("dm conversation", fmt.Sprintf("%s/%s", a, b))
	}
	if err != nil {
		return nil, err
	}
	if err := s.attachMembers(ctx, s.db, c); err != nil {
		return nil, err
	}
	return c, nil
}

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

func scanMessage(sc sqliteScanner) (*core.Message, error) {
	var m core.Message
	var encrypted, pinned int
	var wrappedKeys, fileIDs, mentions string
	var scheduled, edited, deleted sql.NullString
	var created string
	if err := sc.Scan(&m.ID, &m.ConversationID, &m.SenderID, &m.ClientMsgID, &m.Seq, &m.Kind, &m.Body,
		&encrypted, &wrappedKeys, &m.ReplyTo, &m.ForwardedFrom, &fileIDs, &mentions, &pinned,
		&scheduled, &edited, &deleted, &created); err != nil {
		return nil, err
	}
	m.Encrypted = encrypted != 0
	m.Pinned = pinned != 0
	if err := unmarshalJSONVal(wrappedKeys, &m.WrappedKeys); err != nil {
		return nil, fmt.Errorf("message %s wrapped_keys: %w", m.ID, err)
	}
	if err := unmarshalJSONVal(fileIDs, &m.FileIDs); err != nil {
		return nil, fmt.Errorf("message %s file_ids: %w", m.ID, err)
	}
	if err := unmarshalJSONVal(mentions, &m.Mentions); err != nil {
		return nil, fmt.Errorf("message %s mentions: %w", m.ID, err)
	}
	m.ScheduledFor = sqliteParseTimePtr(scheduled)
	m.EditedAt = sqliteParseTimePtr(edited)
	m.DeletedAt = sqliteParseTimePtr(deleted)
	m.CreatedAt = sqliteParseTime(created)
	return &m, nil
}

func (s *SQLiteStore) attachReactions(ctx context.Context, q sqliteQuerier, m *core.Message) error {
	// rowid order == the order reactions were added (memory semantics).
	rows, err := q.QueryContext(ctx,
		`SELECT emoji, user_id FROM message_reactions WHERE message_id = ? ORDER BY rowid ASC`, m.ID)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	var reactions map[string][]core.UserID
	for rows.Next() {
		var emoji string
		var uid core.UserID
		if err := rows.Scan(&emoji, &uid); err != nil {
			return err
		}
		if reactions == nil {
			reactions = map[string][]core.UserID{}
		}
		reactions[emoji] = append(reactions[emoji], uid)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	m.Reactions = reactions
	return nil
}

func (s *SQLiteStore) attachReactionsAll(ctx context.Context, q sqliteQuerier, msgs []core.Message) error {
	for i := range msgs {
		if err := s.attachReactions(ctx, q, &msgs[i]); err != nil {
			return err
		}
	}
	return nil
}

// CreateMessage assigns ID (if empty), CreatedAt (if zero) and the next
// per-conversation Seq, in one transaction, via the conversations
// seq_counter (atomic increment in the same tx; MAX(seq)+1 fallback
// only when no conversation row exists). If a message with the same
// (conversation, sender_id, client_msg_id) already exists it is loaded
// into m and returned without error, consuming no Seq.
func (s *SQLiteStore) CreateMessage(ctx context.Context, m *core.Message) error {
	if m == nil {
		return sqliteValidation("create message: nil message")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // committed below on the insert path

	if m.ClientMsgID != "" {
		existing, err := scanMessage(tx.QueryRowContext(ctx,
			`SELECT `+msgCols+` FROM messages
			 WHERE conversation_id = ? AND sender_id = ? AND client_msg_id = ?`,
			m.ConversationID, m.SenderID, m.ClientMsgID))
		if err == nil {
			if err := s.attachReactions(ctx, tx, existing); err != nil {
				return err
			}
			*m = *existing
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}

	if m.ID == "" {
		m.ID = core.MessageID(core.NewID())
	}
	if m.CreatedAt.IsZero() {
		m.CreatedAt = sqliteNow()
	}

	res, err := tx.ExecContext(ctx,
		`UPDATE conversations SET seq_counter = seq_counter + 1 WHERE id = ?`, m.ConversationID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 1 {
		if err := tx.QueryRowContext(ctx,
			`SELECT seq_counter FROM conversations WHERE id = ?`, m.ConversationID).Scan(&m.Seq); err != nil {
			return err
		}
	} else {
		if err := tx.QueryRowContext(ctx,
			`SELECT COALESCE(MAX(seq), 0) + 1 FROM messages WHERE conversation_id = ?`, m.ConversationID).
			Scan(&m.Seq); err != nil {
			return err
		}
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO messages (id, conversation_id, sender_id, client_msg_id, seq, kind, body,
			encrypted, wrapped_keys, reply_to, forwarded_from, file_ids, mentions, pinned,
			scheduled_for, edited_at, deleted_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.ID, m.ConversationID, m.SenderID, m.ClientMsgID, m.Seq, m.Kind, m.Body,
		boolInt(m.Encrypted), marshalMapJSON(m.WrappedKeys), m.ReplyTo, m.ForwardedFrom,
		marshalSliceJSON(m.FileIDs), marshalSliceJSON(m.Mentions), boolInt(m.Pinned),
		sqliteFmtTimePtr(m.ScheduledFor), sqliteFmtTimePtr(m.EditedAt), sqliteFmtTimePtr(m.DeletedAt),
		sqliteFmtTime(m.CreatedAt)); err != nil {
		return mapConstraintErr(err)
	}

	for emoji, users := range m.Reactions {
		for _, uid := range users {
			if _, err := tx.ExecContext(ctx,
				`INSERT OR IGNORE INTO message_reactions (message_id, user_id, emoji) VALUES (?, ?, ?)`,
				m.ID, uid, emoji); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func (s *SQLiteStore) GetMessage(ctx context.Context, id core.MessageID) (*core.Message, error) {
	m, err := scanMessage(s.db.QueryRowContext(ctx, `SELECT `+msgCols+` FROM messages WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sqliteNotFound("message", id)
	}
	if err != nil {
		return nil, err
	}
	if err := s.attachReactions(ctx, s.db, m); err != nil {
		return nil, err
	}
	return m, nil
}

func (s *SQLiteStore) ListMessages(ctx context.Context, convID core.ConversationID, beforeSeq int64, limit int) ([]core.Message, error) {
	// Newest first (Seq DESC); pages walk backwards via beforeSeq. Not
	// re-sorted ascending — memory-store reference semantics.
	var rows *sql.Rows
	var err error
	if beforeSeq > 0 {
		rows, err = s.db.QueryContext(ctx,
			`SELECT `+msgCols+` FROM messages WHERE conversation_id = ? AND seq < ? ORDER BY seq DESC LIMIT ?`,
			convID, beforeSeq, sqliteLimit(limit, 50))
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT `+msgCols+` FROM messages WHERE conversation_id = ? ORDER BY seq DESC LIMIT ?`,
			convID, sqliteLimit(limit, 50))
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []core.Message{}
	for rows.Next() {
		m, err := scanMessage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.attachReactionsAll(ctx, s.db, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *SQLiteStore) UpdateMessage(ctx context.Context, m *core.Message) error {
	if m == nil {
		return sqliteValidation("update message: nil message")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	// WrappedKeys is replaced only when supplied (non-nil); a nil map on
	// an edit struct must never wipe E2EE keys. Seq/CreatedAt/ClientMsgID/
	// Sender/Conversation/Reactions are store-managed and untouched here.
	wrappedKeys := marshalMapJSON(m.WrappedKeys)
	if m.WrappedKeys == nil {
		var existing string
		err := tx.QueryRowContext(ctx, `SELECT wrapped_keys FROM messages WHERE id = ?`, m.ID).Scan(&existing)
		if errors.Is(err, sql.ErrNoRows) {
			return sqliteNotFound("message", m.ID)
		}
		if err != nil {
			return err
		}
		wrappedKeys = existing
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE messages SET kind = ?, body = ?, encrypted = ?, wrapped_keys = ?,
			reply_to = ?, forwarded_from = ?, file_ids = ?, mentions = ?, pinned = ?,
			scheduled_for = ?, edited_at = ?, deleted_at = ?
		 WHERE id = ?`,
		m.Kind, m.Body, boolInt(m.Encrypted), wrappedKeys,
		m.ReplyTo, m.ForwardedFrom, marshalSliceJSON(m.FileIDs), marshalSliceJSON(m.Mentions),
		boolInt(m.Pinned), sqliteFmtTimePtr(m.ScheduledFor), sqliteFmtTimePtr(m.EditedAt),
		sqliteFmtTimePtr(m.DeletedAt), m.ID)
	n, err := sqliteRowsAffected(res, err)
	if err != nil {
		return err
	}
	if n == 0 {
		return sqliteNotFound("message", m.ID)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	got, err := s.GetMessage(ctx, m.ID)
	if err != nil {
		return err
	}
	*m = *got
	return nil
}

func (s *SQLiteStore) messageExists(ctx context.Context, q sqliteQuerier, id core.MessageID) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM messages WHERE id = ?`, id).Scan(&n)
	return n > 0, err
}

func (s *SQLiteStore) AddReaction(ctx context.Context, msgID core.MessageID, userID core.UserID, emoji string) error {
	exists, err := s.messageExists(ctx, s.db, msgID)
	if err != nil {
		return err
	}
	if !exists {
		return sqliteNotFound("message", msgID)
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO message_reactions (message_id, user_id, emoji) VALUES (?, ?, ?)`,
		msgID, userID, emoji)
	return err
}

func (s *SQLiteStore) RemoveReaction(ctx context.Context, msgID core.MessageID, userID core.UserID, emoji string) error {
	exists, err := s.messageExists(ctx, s.db, msgID)
	if err != nil {
		return err
	}
	if !exists {
		return sqliteNotFound("message", msgID)
	}
	_, err = s.db.ExecContext(ctx,
		`DELETE FROM message_reactions WHERE message_id = ? AND user_id = ? AND emoji = ?`, msgID, userID, emoji)
	return err
}

func (s *SQLiteStore) SearchMessages(ctx context.Context, userID core.UserID, query string, limit int) ([]core.Message, error) {
	// Visibility: only conversations where the user is a non-banned
	// member; soft-deleted messages excluded (memory semantics).
	pattern := "%" + escapeLike(strings.TrimSpace(query)) + "%"
	rows, err := s.db.QueryContext(ctx,
		// #nosec G202 -- column list is a compile-time constant with hardcoded alias; all values bound parameters
		`SELECT `+prefixedMsgCols("m")+`
		 FROM messages m
		 JOIN conversation_members mem
		   ON mem.conversation_id = m.conversation_id AND mem.user_id = ? AND mem.banned = 0
		 WHERE m.body LIKE ? ESCAPE '\' AND m.deleted_at IS NULL
		 ORDER BY m.created_at DESC, m.seq DESC LIMIT ?`,
		userID, pattern, sqliteLimit(limit, 50))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []core.Message{}
	for rows.Next() {
		m, err := scanMessage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.attachReactionsAll(ctx, s.db, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *SQLiteStore) DueScheduled(ctx context.Context, now time.Time, limit int) ([]core.Message, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+msgCols+` FROM messages
		 WHERE scheduled_for IS NOT NULL AND scheduled_for <= ? AND deleted_at IS NULL
		 ORDER BY scheduled_for ASC, seq ASC LIMIT ?`,
		sqliteFmtTime(now), sqliteLimit(limit, 100))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []core.Message{}
	for rows.Next() {
		m, err := scanMessage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.attachReactionsAll(ctx, s.db, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *SQLiteStore) ListScheduledByUser(ctx context.Context, userID core.UserID, limit int) ([]core.Message, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+msgCols+` FROM messages
		 WHERE sender_id = ? AND scheduled_for IS NOT NULL AND scheduled_for > ? AND deleted_at IS NULL
		 ORDER BY scheduled_for ASC, seq ASC LIMIT ?`,
		userID, sqliteFmtTime(nowUTC()), sqliteLimit(limit, 100))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []core.Message{}
	for rows.Next() {
		m, err := scanMessage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.attachReactionsAll(ctx, s.db, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *SQLiteStore) MarkRead(ctx context.Context, userID core.UserID, convID core.ConversationID, seq int64) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO read_positions (user_id, conversation_id, seq) VALUES (?, ?, ?)
		 ON CONFLICT(user_id, conversation_id) DO UPDATE SET
		   seq = MAX(read_positions.seq, excluded.seq)`,
		userID, convID, seq)
	return err
}

func (s *SQLiteStore) ReadSeq(ctx context.Context, userID core.UserID, convID core.ConversationID) (int64, error) {
	var seq int64
	err := s.db.QueryRowContext(ctx,
		`SELECT seq FROM read_positions WHERE user_id = ? AND conversation_id = ?`, userID, convID).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return seq, nil
}

// ---------------------------------------------------------------------------
// Saved / bookmarks
// ---------------------------------------------------------------------------

func (s *SQLiteStore) SaveEntry(ctx context.Context, userID core.UserID, msgID core.MessageID, kind string) error {
	if kind != "saved" && kind != "bookmark" {
		return sqliteValidation("save entry: invalid kind %q", kind)
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO saved_entries (user_id, message_id, kind, created_at) VALUES (?, ?, ?, ?)`,
		userID, msgID, kind, sqliteFmtTime(sqliteNow()))
	return err
}

func (s *SQLiteStore) UnsaveEntry(ctx context.Context, userID core.UserID, msgID core.MessageID, kind string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM saved_entries WHERE user_id = ? AND message_id = ? AND kind = ?`, userID, msgID, kind)
	return err
}

func (s *SQLiteStore) ListEntries(ctx context.Context, userID core.UserID, kind string, limit int) ([]core.Message, error) {
	// Most recently saved first; soft-deleted messages excluded.
	rows, err := s.db.QueryContext(ctx,
		// #nosec G202 -- column list is a compile-time constant with hardcoded alias; all values bound parameters
		`SELECT `+prefixedMsgCols("m")+`
		 FROM saved_entries se JOIN messages m ON m.id = se.message_id
		 WHERE se.user_id = ? AND se.kind = ? AND m.deleted_at IS NULL
		 ORDER BY se.created_at DESC, m.created_at DESC, m.id DESC LIMIT ?`,
		userID, kind, sqliteLimit(limit, 100))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []core.Message{}
	for rows.Next() {
		m, err := scanMessage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.attachReactionsAll(ctx, s.db, out); err != nil {
		return nil, err
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Files (chunk presence == received_chunks JSON; there is no chunks table
// in schemaV1 — see schema.go)
// ---------------------------------------------------------------------------

func scanFile(sc sqliteScanner) (*core.FileMeta, error) {
	var f core.FileMeta
	var enc, complete int
	var received string
	var expires sql.NullString
	var created, updated string
	if err := sc.Scan(&f.ID, &f.OwnerID, &f.ConversationID, &f.Name, &f.Size, &f.OriginalSize,
		&f.SHA256, &f.MIME, &f.ChunkSize, &f.Chunks, &received, &enc, &complete, &f.Downloads,
		&expires, &created, &updated); err != nil {
		return nil, err
	}
	f.Encrypted = enc != 0
	f.Complete = complete != 0
	if err := unmarshalJSONVal(received, &f.ReceivedChunks); err != nil {
		return nil, fmt.Errorf("file %s received_chunks: %w", f.ID, err)
	}
	f.ExpiresAt = sqliteParseTimePtr(expires)
	f.CreatedAt = sqliteParseTime(created)
	f.UpdatedAt = sqliteParseTime(updated)
	return &f, nil
}

func (s *SQLiteStore) CreateFile(ctx context.Context, f *core.FileMeta) error {
	if f == nil {
		return sqliteValidation("create file: nil file")
	}
	if f.ID == "" {
		f.ID = core.FileID(core.NewID())
	}
	if f.CreatedAt.IsZero() {
		f.CreatedAt = sqliteNow()
	}
	if f.UpdatedAt.IsZero() {
		f.UpdatedAt = f.CreatedAt
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO files (id, owner_id, conversation_id, name, size, original_size, sha256, mime,
			chunk_size, chunks, received_chunks, encrypted, complete, downloads, expires_at, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.ID, f.OwnerID, f.ConversationID, f.Name, f.Size, f.OriginalSize, f.SHA256, f.MIME,
		f.ChunkSize, f.Chunks, marshalSliceJSON(f.ReceivedChunks), boolInt(f.Encrypted),
		boolInt(f.Complete), f.Downloads, sqliteFmtTimePtr(f.ExpiresAt), sqliteFmtTime(f.CreatedAt),
		sqliteFmtTime(f.UpdatedAt))
	return mapConstraintErr(err)
}

func (s *SQLiteStore) GetFile(ctx context.Context, id core.FileID) (*core.FileMeta, error) {
	f, err := scanFile(s.db.QueryRowContext(ctx, `SELECT `+fileCols+` FROM files WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sqliteNotFound("file", id)
	}
	if err != nil {
		return nil, err
	}
	return f, nil
}

// ListFilesByUser returns the union of files owned by the user and files
// in conversations where the user is a non-banned member. EXISTS (not a
// JOIN) keeps one row per file, so the union is deduplicated by file ID.
// Files with an empty conversation_id match only via ownership. Expired
// files are returned (handlers filter expiry separately), as before.
func (s *SQLiteStore) ListFilesByUser(ctx context.Context, userID core.UserID, limit int) ([]core.FileMeta, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+fileCols+` FROM files
		 WHERE owner_id = ?
		    OR (conversation_id <> '' AND EXISTS (
		      SELECT 1 FROM conversation_members m
		      WHERE m.conversation_id = files.conversation_id
		        AND m.user_id = ? AND m.banned = 0))
		 ORDER BY created_at DESC, id ASC LIMIT ?`,
		userID, userID, sqliteLimit(limit, 100))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []core.FileMeta{}
	for rows.Next() {
		f, err := scanFile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *f)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpdateFile(ctx context.Context, f *core.FileMeta) error {
	if f == nil {
		return sqliteValidation("update file: nil file")
	}
	if f.UpdatedAt.IsZero() {
		f.UpdatedAt = sqliteNow()
	}
	// CreatedAt is immutable (memory semantics): not part of the UPDATE.
	res, err := s.db.ExecContext(ctx,
		`UPDATE files SET owner_id = ?, conversation_id = ?, name = ?, size = ?, original_size = ?,
			sha256 = ?, mime = ?, chunk_size = ?, chunks = ?, received_chunks = ?, encrypted = ?,
			complete = ?, downloads = ?, expires_at = ?, updated_at = ?
		 WHERE id = ?`,
		f.OwnerID, f.ConversationID, f.Name, f.Size, f.OriginalSize, f.SHA256, f.MIME,
		f.ChunkSize, f.Chunks, marshalSliceJSON(f.ReceivedChunks), boolInt(f.Encrypted),
		boolInt(f.Complete), f.Downloads, sqliteFmtTimePtr(f.ExpiresAt), sqliteFmtTime(f.UpdatedAt), f.ID)
	n, err := sqliteRowsAffected(res, err)
	if err != nil {
		return err
	}
	if n == 0 {
		return sqliteNotFound("file", f.ID)
	}
	got, err := s.GetFile(ctx, f.ID)
	if err != nil {
		return err
	}
	*f = *got
	return nil
}

func (s *SQLiteStore) DeleteFile(ctx context.Context, id core.FileID) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM files WHERE id = ?`, id)
	n, err := sqliteRowsAffected(res, err)
	if err != nil {
		return err
	}
	if n == 0 {
		return sqliteNotFound("file", id)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Invites
// ---------------------------------------------------------------------------

func scanInvite(sc sqliteScanner) (*core.Invite, error) {
	var inv core.Invite
	var expires sql.NullString
	var created string
	if err := sc.Scan(&inv.Code, &inv.ConversationID, &inv.CreatedBy, &inv.MaxUses, &inv.Uses, &expires, &created); err != nil {
		return nil, err
	}
	inv.ExpiresAt = sqliteParseTimePtr(expires)
	inv.CreatedAt = sqliteParseTime(created)
	return &inv, nil
}

func (s *SQLiteStore) CreateInvite(ctx context.Context, inv *core.Invite) error {
	if inv == nil {
		return sqliteValidation("create invite: nil invite")
	}
	if inv.Code == "" {
		inv.Code = core.InviteCode(core.NewID())
	}
	if inv.CreatedAt.IsZero() {
		inv.CreatedAt = sqliteNow()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO invites (code, conversation_id, created_by, max_uses, uses, expires_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		inv.Code, inv.ConversationID, inv.CreatedBy, inv.MaxUses, inv.Uses,
		sqliteFmtTimePtr(inv.ExpiresAt), sqliteFmtTime(inv.CreatedAt))
	return mapConstraintErr(err)
}

func (s *SQLiteStore) GetInvite(ctx context.Context, code core.InviteCode) (*core.Invite, error) {
	inv, err := scanInvite(s.db.QueryRowContext(ctx, `SELECT `+inviteCols+` FROM invites WHERE code = ?`, code))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sqliteNotFound("invite", code)
	}
	if err != nil {
		return nil, err
	}
	return inv, nil
}

// ConsumeInvite atomically checks expiry/uses and increments Uses.
// GetInvite does not enforce expiry; consumption does.
func (s *SQLiteStore) ConsumeInvite(ctx context.Context, code core.InviteCode) (*core.Invite, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck

	inv, err := scanInvite(tx.QueryRowContext(ctx, `SELECT `+inviteCols+` FROM invites WHERE code = ?`, code))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sqliteNotFound("invite", code)
	}
	if err != nil {
		return nil, err
	}
	if inv.ExpiresAt != nil && !inv.ExpiresAt.After(sqliteNow()) {
		return nil, fmt.Errorf("invite %q expired: %w", code, core.ErrExpired)
	}
	if inv.MaxUses > 0 && inv.Uses >= inv.MaxUses {
		return nil, fmt.Errorf("invite %q exhausted: %w", code, core.ErrExpired)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE invites SET uses = uses + 1 WHERE code = ?`, code); err != nil {
		return nil, err
	}
	inv.Uses++
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return inv, nil
}

// ---------------------------------------------------------------------------
// Social graph & moderation
// ---------------------------------------------------------------------------

func (s *SQLiteStore) Block(ctx context.Context, a, b core.UserID) error {
	if a == b {
		return sqliteValidation("block: cannot block self")
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO blocks (blocker_user_id, blocked_user_id) VALUES (?, ?)`, a, b)
	return err
}

func (s *SQLiteStore) Unblock(ctx context.Context, a, b core.UserID) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM blocks WHERE blocker_user_id = ? AND blocked_user_id = ?`, a, b)
	return err
}

func (s *SQLiteStore) IsBlocked(ctx context.Context, a, b core.UserID) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM blocks WHERE blocker_user_id = ? AND blocked_user_id = ?`, a, b).Scan(&n)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (s *SQLiteStore) ListBlocked(ctx context.Context, a core.UserID) ([]core.UserID, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT blocked_user_id FROM blocks WHERE blocker_user_id = ? ORDER BY blocked_user_id ASC`, a)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []core.UserID{}
	for rows.Next() {
		var id core.UserID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func scanReport(sc sqliteScanner) (*core.Report, error) {
	var r core.Report
	var created string
	if err := sc.Scan(&r.ID, &r.ReporterID, &r.TargetType, &r.TargetID, &r.Reason, &r.Status, &created); err != nil {
		return nil, err
	}
	r.CreatedAt = sqliteParseTime(created)
	return &r, nil
}

func (s *SQLiteStore) CreateReport(ctx context.Context, r *core.Report) error {
	if r == nil {
		return sqliteValidation("create report: nil report")
	}
	if r.ID == "" {
		r.ID = core.NewID()
	}
	if r.Status == "" {
		r.Status = "open"
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = sqliteNow()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO reports (id, reporter_id, target_type, target_id, reason, status, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.ReporterID, r.TargetType, r.TargetID, r.Reason, r.Status, sqliteFmtTime(r.CreatedAt))
	return mapConstraintErr(err)
}

func (s *SQLiteStore) ListReports(ctx context.Context, status string, limit int) ([]core.Report, error) {
	query := `SELECT ` + reportCols + ` FROM reports`
	args := []any{}
	if status != "" {
		query += ` WHERE status = ?`
		args = append(args, status)
	}
	query += ` ORDER BY created_at DESC, id ASC LIMIT ?`
	args = append(args, sqliteLimit(limit, 100))

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []core.Report{}
	for rows.Next() {
		r, err := scanReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) SetReportStatus(ctx context.Context, id, status string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE reports SET status = ? WHERE id = ?`, status, id)
	n, err := sqliteRowsAffected(res, err)
	if err != nil {
		return err
	}
	if n == 0 {
		return sqliteNotFound("report", id)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Audit (append-only) & presence
// ---------------------------------------------------------------------------

func (s *SQLiteStore) AddAudit(ctx context.Context, e *core.AuditEvent) error {
	if e == nil {
		return sqliteValidation("add audit: nil event")
	}
	if e.ID == "" {
		e.ID = core.NewID()
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = sqliteNow()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO audit_events (id, actor_id, action, target, details, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		e.ID, e.ActorID, e.Action, e.Target, e.Details, sqliteFmtTime(e.CreatedAt))
	return mapConstraintErr(err)
}

func (s *SQLiteStore) ListAudit(ctx context.Context, limit int) ([]core.AuditEvent, error) {
	// Newest first; rowid breaks CreatedAt ties in insertion order.
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, actor_id, action, target, details, created_at FROM audit_events
		 ORDER BY created_at DESC, rowid DESC LIMIT ?`, sqliteLimit(limit, 100))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []core.AuditEvent{}
	for rows.Next() {
		var e core.AuditEvent
		var created string
		if err := rows.Scan(&e.ID, &e.ActorID, &e.Action, &e.Target, &e.Details, &created); err != nil {
			return nil, err
		}
		e.CreatedAt = sqliteParseTime(created)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) SetPresence(ctx context.Context, userID core.UserID, status string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO presence (user_id, status, last_seen) VALUES (?, ?, ?)
		 ON CONFLICT(user_id) DO UPDATE SET status = excluded.status, last_seen = excluded.last_seen`,
		userID, status, sqliteFmtTime(sqliteNow()))
	return err
}

func (s *SQLiteStore) GetPresence(ctx context.Context, userID core.UserID) (*core.Presence, error) {
	var p core.Presence
	var lastSeen string
	err := s.db.QueryRowContext(ctx,
		`SELECT user_id, status, last_seen FROM presence WHERE user_id = ?`, userID).
		Scan(&p.UserID, &p.Status, &lastSeen)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sqliteNotFound("presence", userID)
	}
	if err != nil {
		return nil, err
	}
	p.LastSeen = sqliteParseTime(lastSeen)
	return &p, nil
}

func (s *SQLiteStore) ListPresence(ctx context.Context) ([]core.Presence, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT user_id, status, last_seen FROM presence ORDER BY user_id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []core.Presence{}
	for rows.Next() {
		var p core.Presence
		var lastSeen string
		if err := rows.Scan(&p.UserID, &p.Status, &lastSeen); err != nil {
			return nil, err
		}
		p.LastSeen = sqliteParseTime(lastSeen)
		out = append(out, p)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// Webhooks (outbound)
// ---------------------------------------------------------------------------

func scanWebhook(sc sqliteScanner) (*core.Webhook, error) {
	var w core.Webhook
	var events string
	var active int
	var created string
	if err := sc.Scan(&w.ID, &w.OwnerID, &w.URL, &events, &w.Secret, &active, &created); err != nil {
		return nil, err
	}
	w.Active = active != 0
	w.CreatedAt = sqliteParseTime(created)
	if err := unmarshalJSONVal(events, &w.Events); err != nil {
		return nil, fmt.Errorf("webhook %s events: %w", w.ID, err)
	}
	return &w, nil
}

func (s *SQLiteStore) CreateWebhook(ctx context.Context, w *core.Webhook) error {
	if w == nil {
		return sqliteValidation("create webhook: nil webhook")
	}
	if w.ID == "" {
		w.ID = core.NewID()
	}
	if w.CreatedAt.IsZero() {
		w.CreatedAt = sqliteNow()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO webhooks (id, owner_id, url, events, secret, active, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		w.ID, w.OwnerID, w.URL, marshalSliceJSON(w.Events), w.Secret, boolInt(w.Active), sqliteFmtTime(w.CreatedAt))
	return mapConstraintErr(err)
}

func (s *SQLiteStore) ListWebhooks(ctx context.Context, ownerID core.UserID) ([]core.Webhook, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+webhookCols+` FROM webhooks WHERE owner_id = ? ORDER BY created_at ASC, id ASC`, ownerID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []core.Webhook{}
	for rows.Next() {
		w, err := scanWebhook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *w)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteWebhook(ctx context.Context, id string) error {
	// Idempotent: deleting a missing webhook succeeds silently
	// (memory-store reference semantics).
	_, err := s.db.ExecContext(ctx, `DELETE FROM webhooks WHERE id = ?`, id)
	return err
}

func (s *SQLiteStore) ListActiveWebhooks(ctx context.Context) ([]core.Webhook, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+webhookCols+` FROM webhooks WHERE active = 1 ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []core.Webhook{}
	for rows.Next() {
		w, err := scanWebhook(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *w)
	}
	return out, rows.Err()
}
