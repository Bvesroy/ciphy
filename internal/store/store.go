// Package store is Ciphy's persistence boundary. Implementations: SQLite
// (production/self-hosted, database/sql + modernc.org/sqlite) and in-memory
// (tests/dev). The server depends only on this interface; the schema lives in
// schema.go and is versioned by migrations.go (expand-contract).
//
// Delivery semantics: the store assigns per-conversation Seq and deduplicates
// on (sender_id, client_msg_id). Transports may retry (at-least-once); the
// store's idempotency makes the observable effect exactly-once per message ID.
package store

import (
	"context"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
)

// Store is the full persistence contract.
type Store interface {
	Close() error

	// Users & auth
	CreateUser(ctx context.Context, u *core.User) error
	GetUserByUsername(ctx context.Context, username string) (*core.User, error)
	GetUserByID(ctx context.Context, id core.UserID) (*core.User, error)
	SearchUsers(ctx context.Context, query string, limit int) ([]core.User, error)
	SetUserDisabled(ctx context.Context, id core.UserID, disabled bool) error
	SetUserRole(ctx context.Context, id core.UserID, role string) error
	// ListExpiredGuests returns non-disabled guest users whose expiry is
	// before now (oldest expiry first). Used by the server scheduler purge.
	ListExpiredGuests(ctx context.Context, now time.Time) ([]core.User, error)
	// TombstoneUser disables a user and revokes its tokens and devices,
	// deletes its presence, and removes all its conversation memberships.
	// The user row and its messages are kept. Idempotent for existing users.
	TombstoneUser(ctx context.Context, userID core.UserID) error

	// Devices
	CreateDevice(ctx context.Context, d *core.Device) error
	GetDevice(ctx context.Context, id core.DeviceID) (*core.Device, error)
	ListDevicesByUser(ctx context.Context, userID core.UserID) ([]core.Device, error)
	RevokeDevice(ctx context.Context, id core.DeviceID) error

	// Tokens: only SHA-256 hashes of bearer tokens are stored.
	CreateToken(ctx context.Context, userID core.UserID, deviceID core.DeviceID, tokenHash string, expiresAt time.Time) error
	GetToken(ctx context.Context, tokenHash string) (core.UserID, core.DeviceID, time.Time, error)
	RevokeToken(ctx context.Context, tokenHash string) error
	RevokeUserTokens(ctx context.Context, userID core.UserID) error
	RevokeDeviceTokens(ctx context.Context, deviceID core.DeviceID) error

	// Conversations & members
	CreateConversation(ctx context.Context, c *core.Conversation) error
	GetConversation(ctx context.Context, id core.ConversationID) (*core.Conversation, error)
	ListConversationsByUser(ctx context.Context, userID core.UserID) ([]core.Conversation, error)
	ListPublicConversations(ctx context.Context, limit int) ([]core.Conversation, error)
	UpdateConversation(ctx context.Context, c *core.Conversation) error
	AddMember(ctx context.Context, convID core.ConversationID, m core.Member) error
	RemoveMember(ctx context.Context, convID core.ConversationID, userID core.UserID) error
	SetMemberRole(ctx context.Context, convID core.ConversationID, userID core.UserID, role string) error
	SetMemberBanned(ctx context.Context, convID core.ConversationID, userID core.UserID, banned bool) error
	FindDM(ctx context.Context, a, b core.UserID) (*core.Conversation, error)

	// Messages
	CreateMessage(ctx context.Context, m *core.Message) error // assigns ID if empty, Seq, CreatedAt; dedups
	GetMessage(ctx context.Context, id core.MessageID) (*core.Message, error)
	ListMessages(ctx context.Context, convID core.ConversationID, beforeSeq int64, limit int) ([]core.Message, error)
	UpdateMessage(ctx context.Context, m *core.Message) error // edit/delete/pin fields replaced
	AddReaction(ctx context.Context, msgID core.MessageID, userID core.UserID, emoji string) error
	RemoveReaction(ctx context.Context, msgID core.MessageID, userID core.UserID, emoji string) error
	SearchMessages(ctx context.Context, userID core.UserID, query string, limit int) ([]core.Message, error)
	DueScheduled(ctx context.Context, now time.Time, limit int) ([]core.Message, error)
	// ListScheduledByUser returns the user's own not-yet-due scheduled messages, soonest first.
	ListScheduledByUser(ctx context.Context, userID core.UserID, limit int) ([]core.Message, error)
	MarkRead(ctx context.Context, userID core.UserID, convID core.ConversationID, seq int64) error
	ReadSeq(ctx context.Context, userID core.UserID, convID core.ConversationID) (int64, error)

	// Saved / bookmarks (kind = "saved" | "bookmark")
	SaveEntry(ctx context.Context, userID core.UserID, msgID core.MessageID, kind string) error
	UnsaveEntry(ctx context.Context, userID core.UserID, msgID core.MessageID, kind string) error
	ListEntries(ctx context.Context, userID core.UserID, kind string, limit int) ([]core.Message, error)

	// Files
	CreateFile(ctx context.Context, f *core.FileMeta) error
	GetFile(ctx context.Context, id core.FileID) (*core.FileMeta, error)
	ListFilesByUser(ctx context.Context, userID core.UserID, limit int) ([]core.FileMeta, error)
	UpdateFile(ctx context.Context, f *core.FileMeta) error
	DeleteFile(ctx context.Context, id core.FileID) error

	// Invites
	CreateInvite(ctx context.Context, inv *core.Invite) error
	GetInvite(ctx context.Context, code core.InviteCode) (*core.Invite, error)
	ConsumeInvite(ctx context.Context, code core.InviteCode) (*core.Invite, error)

	// Social graph & moderation
	Block(ctx context.Context, a, b core.UserID) error
	Unblock(ctx context.Context, a, b core.UserID) error
	IsBlocked(ctx context.Context, a, b core.UserID) (bool, error)
	ListBlocked(ctx context.Context, a core.UserID) ([]core.UserID, error)
	CreateReport(ctx context.Context, r *core.Report) error
	ListReports(ctx context.Context, status string, limit int) ([]core.Report, error)
	SetReportStatus(ctx context.Context, id, status string) error

	// Audit (append-only) & presence
	AddAudit(ctx context.Context, e *core.AuditEvent) error
	ListAudit(ctx context.Context, limit int) ([]core.AuditEvent, error)
	SetPresence(ctx context.Context, userID core.UserID, status string) error
	GetPresence(ctx context.Context, userID core.UserID) (*core.Presence, error)
	ListPresence(ctx context.Context) ([]core.Presence, error)

	// Webhooks (outbound)
	CreateWebhook(ctx context.Context, w *core.Webhook) error
	ListWebhooks(ctx context.Context, ownerID core.UserID) ([]core.Webhook, error)
	DeleteWebhook(ctx context.Context, id string) error
	ListActiveWebhooks(ctx context.Context) ([]core.Webhook, error)
}
