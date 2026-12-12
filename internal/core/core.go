// Package core defines Ciphy's shared domain types. It has no dependencies on
// transport, UI, server, or storage implementations (see
// docs/architecture/interface-contract.md). All swarm agents code against these
// types; do not add business logic here.
package core

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// IDs are opaque, unguessable strings (128-bit random, hex-encoded).
type (
	UserID         string
	DeviceID       string
	ConversationID string
	MessageID      string
	FileID         string
	InviteCode     string
)

// NewID returns a fresh random ID.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand failure is unrecoverable
	}
	return hex.EncodeToString(b[:])
}

// Conversation kinds.
const (
	KindDM         = "dm"
	KindGroup      = "group"
	KindCommunity  = "community"
	KindChannel    = "channel"
	KindRoomPublic = "room_public"
	// KindCodeRoom is a password-code room: membership and message
	// decryption both require the shared room code (see
	// docs/architecture/interface-contract.md "Code rooms").
	KindCodeRoom    = "code_room"
	KindRoomPrivate = "room_private"
)

// Member roles, ordered by privilege via RoleRank.
const (
	RoleOwner     = "owner"
	RoleAdmin     = "admin"
	RoleModerator = "moderator"
	RoleMember    = "member"
)

// RoleRank returns privilege rank (higher is more privileged); unknown roles rank 0.
func RoleRank(role string) int {
	switch strings.ToLower(role) {
	case RoleOwner:
		return 4
	case RoleAdmin:
		return 3
	case RoleModerator:
		return 2
	case RoleMember:
		return 1
	default:
		return 0
	}
}

// User is a Ciphy account. PasswordHash is a server-side secret and is never
// serialized to clients (json:"-").
type User struct {
	ID           UserID     `json:"id"`
	Username     string     `json:"username"` // normalized lowercase, unique per server
	DisplayName  string     `json:"display_name"`
	Role         string     `json:"role"` // "user" | "admin"
	PasswordHash string     `json:"-"`
	CreatedAt    time.Time  `json:"created_at"`
	DisabledAt   *time.Time `json:"disabled_at,omitempty"`
	// Guest is a temporary account (24h): GuestExpiresAt bounds its life;
	// expired guests are rejected by auth middleware and purged by the
	// server scheduler (tombstoned: disabled, tokens/devices revoked).
	Guest          bool       `json:"guest,omitempty"`
	GuestExpiresAt *time.Time `json:"guest_expires_at,omitempty"`
	// NoPassword marks a public throwaway account: no usable login
	// password exists (server stores a hash of random bytes); the issued
	// device token is the only credential. Discoverable in search.
	NoPassword bool `json:"no_password,omitempty"`
	// ConnectSalt/ConnectVerifier implement the optional second secret
	// ("connect password"): users who set one are hidden from search and
	// DM creation requires presenting the verifier. Salt is public hex;
	// verifier is HEX(SHA256(salt||connectCode)), never serialized.
	ConnectSalt     string `json:"connect_salt,omitempty"`
	ConnectVerifier string `json:"-"`
}

// PublicUser is the client-facing projection of User (device keys excluded).
type PublicUser struct {
	ID          UserID `json:"id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	Role        string `json:"role"`
	Guest       bool   `json:"guest,omitempty"`
	NoPassword  bool   `json:"no_password,omitempty"`
}

// ToPublic projects a User for clients.
func (u *User) ToPublic() PublicUser {
	return PublicUser{ID: u.ID, Username: u.Username, DisplayName: u.DisplayName, Role: u.Role, Guest: u.Guest, NoPassword: u.NoPassword}
}

// Device is one registered client installation with its own keypair.
// Public keys are base64 (raw 32-byte) X25519 / Ed25519 keys.
type Device struct {
	ID               DeviceID   `json:"id"`
	UserID           UserID     `json:"user_id"`
	Name             string     `json:"name"`
	X25519PublicKey  string     `json:"x25519_public_key,omitempty"`
	Ed25519PublicKey string     `json:"ed25519_public_key,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
}

// Member is a conversation membership row.
type Member struct {
	UserID   UserID    `json:"user_id"`
	Role     string    `json:"role"`
	JoinedAt time.Time `json:"joined_at"`
	Banned   bool      `json:"banned,omitempty"`
	Muted    bool      `json:"muted,omitempty"`
}

// Conversation is a DM, group, community, channel, or room.
// When E2EE is true the server stores only ciphertext in Message.Body and
// Message.WrappedKeys carries per-recipient wrapped message keys.
type Conversation struct {
	ID      ConversationID `json:"id"`
	Kind    string         `json:"kind"`
	Name    string         `json:"name"`
	OwnerID UserID         `json:"owner_id"`
	Members []Member       `json:"members,omitempty"`
	Public  bool           `json:"public,omitempty"`
	E2EE    bool           `json:"e2ee,omitempty"`
	// CodeProtected rooms (KindCodeRoom): messages are encrypted client-side
	// under a key derived from the shared room code (Argon2id, CodeSalt).
	// CodeSalt is public (hex, 16 bytes); CodeVerifier is a server-only
	// hex(SHA-256(salt||code)) join proof, never serialized to clients.
	CodeProtected bool      `json:"code_protected,omitempty"`
	CodeSalt      string    `json:"code_salt,omitempty"`
	CodeVerifier  string    `json:"-"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// MemberByID returns the membership for u, or nil.
func (c *Conversation) MemberByID(u UserID) *Member {
	for i := range c.Members {
		if c.Members[i].UserID == u {
			return &c.Members[i]
		}
	}
	return nil
}

// IsMember reports whether u is a non-banned member.
func (c *Conversation) IsMember(u UserID) bool {
	m := c.MemberByID(u)
	return m != nil && !m.Banned
}

// Message is a single message. Seq is a server-assigned per-conversation
// monotonically increasing sequence number used for ordering/history paging.
// ClientMsgID is the client-generated idempotency key: (SenderID, ClientMsgID)
// is unique per conversation, so retries never duplicate.
type Message struct {
	ID             MessageID      `json:"id"`
	ConversationID ConversationID `json:"conversation_id"`
	SenderID       UserID         `json:"sender_id"`
	ClientMsgID    string         `json:"client_msg_id"`
	Seq            int64          `json:"seq"`
	Kind           string         `json:"kind"` // text|file|system
	Body           string         `json:"body"` // plaintext, or base64 ciphertext when Encrypted
	Encrypted      bool           `json:"encrypted,omitempty"`
	// WrappedKeys maps deviceID -> base64(wrapped per-message AES key) for E2EE.
	WrappedKeys   map[string]string   `json:"wrapped_keys,omitempty"`
	ReplyTo       MessageID           `json:"reply_to,omitempty"`
	ForwardedFrom MessageID           `json:"forwarded_from,omitempty"`
	FileIDs       []FileID            `json:"file_ids,omitempty"`
	Mentions      []string            `json:"mentions,omitempty"`  // usernames, server-extracted
	Reactions     map[string][]UserID `json:"reactions,omitempty"` // emoji -> users
	Pinned        bool                `json:"pinned,omitempty"`
	ScheduledFor  *time.Time          `json:"scheduled_for,omitempty"`
	EditedAt      *time.Time          `json:"edited_at,omitempty"`
	DeletedAt     *time.Time          `json:"deleted_at,omitempty"`
	CreatedAt     time.Time           `json:"created_at"`
}

// FileMeta describes a chunked file transfer. Data lives in the server's file
// storage abstraction, chunked at ChunkSize bytes; SHA256 is over the stored
// (possibly encrypted) byte stream so integrity is verifiable end-to-end.
type FileMeta struct {
	ID             FileID         `json:"id"`
	OwnerID        UserID         `json:"owner_id"`
	ConversationID ConversationID `json:"conversation_id,omitempty"`
	Name           string         `json:"name"`
	Size           int64          `json:"size"` // stored bytes
	OriginalSize   int64          `json:"original_size,omitempty"`
	SHA256         string         `json:"sha256"`
	MIME           string         `json:"mime,omitempty"`
	ChunkSize      int64          `json:"chunk_size"`
	Chunks         int            `json:"chunks"`
	ReceivedChunks []int          `json:"received_chunks,omitempty"` // numbers present (resume)
	Encrypted      bool           `json:"encrypted,omitempty"`
	Complete       bool           `json:"complete,omitempty"`
	Downloads      int            `json:"downloads,omitempty"`
	ExpiresAt      *time.Time     `json:"expires_at,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
}

// Invite is a single/multi-use expiring conversation invitation.
type Invite struct {
	Code           InviteCode     `json:"code"`
	ConversationID ConversationID `json:"conversation_id"`
	CreatedBy      UserID         `json:"created_by"`
	MaxUses        int            `json:"max_uses"` // 0 = unlimited
	Uses           int            `json:"uses"`
	ExpiresAt      *time.Time     `json:"expires_at,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
}

// AuditEvent is an append-only security/administration record.
type AuditEvent struct {
	ID        string    `json:"id"`
	ActorID   UserID    `json:"actor_id,omitempty"`
	Action    string    `json:"action"`
	Target    string    `json:"target,omitempty"`
	Details   string    `json:"details,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// Report is a user moderation report.
type Report struct {
	ID         string    `json:"id"`
	ReporterID UserID    `json:"reporter_id"`
	TargetType string    `json:"target_type"` // user|message|conversation
	TargetID   string    `json:"target_id"`
	Reason     string    `json:"reason"`
	Status     string    `json:"status"` // open|resolved|dismissed
	CreatedAt  time.Time `json:"created_at"`
}

// Presence is ephemeral-ish user availability (stored last-known).
type Presence struct {
	UserID   UserID    `json:"user_id"`
	Status   string    `json:"status"` // online|away|dnd|offline
	LastSeen time.Time `json:"last_seen"`
}

// Webhook is an outbound notification subscription (server-side).
type Webhook struct {
	ID        string    `json:"id"`
	OwnerID   UserID    `json:"owner_id"`
	URL       string    `json:"url"`
	Events    []string  `json:"events"` // message.created, file.uploaded, ...
	Secret    string    `json:"-"`      // HMAC key, never returned after creation
	Active    bool      `json:"active"`
	CreatedAt time.Time `json:"created_at"`
}

// Event is the WebSocket / federation envelope.
type Event struct {
	Type           string         `json:"type"` // message.created, message.updated, typing, presence, ping, pong...
	ConversationID ConversationID `json:"conversation_id,omitempty"`
	Message        *Message       `json:"message,omitempty"`
	UserID         UserID         `json:"user_id,omitempty"`
	Data           map[string]any `json:"data,omitempty"`
	Timestamp      time.Time      `json:"timestamp"`
}

// NormalizeUsername lowercases and trims a username.
func NormalizeUsername(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// Domain errors. Map with HTTPStatus.
var (
	ErrNotFound     = errors.New("not found")
	ErrUnauthorized = errors.New("unauthorized")
	ErrForbidden    = errors.New("forbidden")
	ErrValidation   = errors.New("validation failed")
	ErrConflict     = errors.New("conflict")
	ErrRateLimited  = errors.New("rate limited")
	ErrUnsupported  = errors.New("unsupported")
	ErrBlocked      = errors.New("blocked")
	ErrExpired      = errors.New("expired or exhausted")
)

// HTTPStatus maps a domain error to an HTTP status code.
func HTTPStatus(err error) int {
	switch {
	case errors.Is(err, ErrNotFound):
		return 404
	case errors.Is(err, ErrUnauthorized):
		return 401
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrBlocked):
		return 403
	case errors.Is(err, ErrValidation):
		return 400
	case errors.Is(err, ErrConflict):
		return 409
	case errors.Is(err, ErrRateLimited):
		return 429
	case errors.Is(err, ErrUnsupported):
		return 501
	case errors.Is(err, ErrExpired):
		return 410
	default:
		return 500
	}
}
