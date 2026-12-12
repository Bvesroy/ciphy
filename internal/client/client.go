// client.go is Ciphy's synchronous REST client (non-file endpoints; see
// files_client.go for chunked transfer, outbox.go for the offline queue).
//
// Conventions, per docs/architecture/interface-contract.md:
//   - API base is /api/v1 under Config.ServerURL (a ServerURL already ending
//     in /api/v1 is honoured, not doubled).
//   - Auth is `Authorization: Bearer <token>` (omitted when no token is set).
//   - Errors are decoded from {"error":"..."} into *APIError with the HTTP
//     status code preserved.
//   - Default HTTP timeout is 30s for JSON calls; file operations use a
//     separate client with no total timeout (the caller's context governs).
//
// Response decoding is deliberately tolerant of envelope variants
// ({"data": ...}, {"message": ...}, bare object/array) because the server
// implementation is written against the same contract in parallel; a bare
// object/array per the contract always decodes, and common wrappers are
// unwrapped as a fallback.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/Bvesroy/ciphy/internal/androiddns"
	"github.com/Bvesroy/ciphy/internal/core"
)

// defaultTimeout bounds non-file HTTP calls.
const defaultTimeout = 30 * time.Second

// maxJSONResponse bounds a JSON response body read (defence against a
// misbehaving server streaming unbounded data).
const maxJSONResponse = 32 << 20

// APIError is a non-2xx response. Message is the server's {"error"} string
// when present, otherwise the HTTP status text.
type APIError struct {
	StatusCode int
	Message    string
	Method     string
	Path       string
}

func (e *APIError) Error() string {
	msg := strings.TrimSpace(e.Message)
	if msg == "" {
		msg = http.StatusText(e.StatusCode)
	}
	if e.Method != "" && e.Path != "" {
		return fmt.Sprintf("ciphy: %s %s: %d %s", e.Method, e.Path, e.StatusCode, msg)
	}
	return fmt.Sprintf("ciphy: %d %s", e.StatusCode, msg)
}

// Client is a synchronous Ciphy REST client. The zero value is not usable;
// construct with New. It is safe for concurrent use (the token may be read by
// Token/WSURL while Login/Logout update it).
type Client struct {
	cfg Config // Token/HookToken guarded by mu; ServerURL/Servers immutable after New

	mu         sync.Mutex
	httpClient *http.Client // 30s timeout (JSON endpoints)
	fileHTTP   *http.Client // no total timeout (chunk transfer)
}

// New returns a Client for cfg. When cfg.ServerURL is empty and cfg.Servers
// is non-empty, Servers[0] is used as the server URL.
func New(cfg Config) *Client {
	if cfg.ServerURL == "" && len(cfg.Servers) > 0 {
		cfg.ServerURL = cfg.Servers[0]
	}
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: androiddns.DialContext, ForceAttemptHTTP2: true}
	return &Client{
		cfg:        cfg,
		httpClient: &http.Client{Timeout: defaultTimeout, Transport: tr},
		fileHTTP:   &http.Client{Transport: tr},
	}
}

// BaseURL returns the configured server URL with any trailing slash trimmed.
func (c *Client) BaseURL() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.TrimRight(c.cfg.ServerURL, "/")
}

// rootBase is BaseURL without a trailing /api/v1 suffix (server origin).
func (c *Client) rootBase() string {
	return strings.TrimSuffix(c.BaseURL(), "/api/v1")
}

// apiBase is BaseURL with /api/v1 appended unless already present.
func (c *Client) apiBase() string {
	b := c.BaseURL()
	if strings.HasSuffix(b, "/api/v1") {
		return b
	}
	return b + "/api/v1"
}

// Token returns the client's current bearer token (empty when logged out).
func (c *Client) Token() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg.Token
}

// SetToken replaces the current bearer token. It is an addition beyond the
// binding contract, for callers that restore a session outside Login.
func (c *Client) SetToken(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cfg.Token = token
}

// HookToken returns the hook token last obtained via EnsureHookToken (or the
// configured one).
func (c *Client) HookToken() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg.HookToken
}

// Config returns a snapshot of the client's configuration with the current
// token/hook token filled in — suitable for persisting via Config.Save.
func (c *Client) Config() Config {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg
}

func (c *Client) setToken(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cfg.Token = token
}

func (c *Client) setHookToken(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cfg.HookToken = token
}

// WSURL returns the WebSocket URL for the realtime endpoint:
// the ServerURL scheme is mapped https->wss and http->ws (wss/ws pass
// through; a bare host gets ws://), any /api/v1 suffix is stripped, and
// "/ws?token=<token>" is appended.
func (c *Client) WSURL() string {
	base := c.rootBase()
	var ws string
	switch {
	case strings.HasPrefix(base, "https://"):
		ws = "wss://" + strings.TrimPrefix(base, "https://")
	case strings.HasPrefix(base, "http://"):
		ws = "ws://" + strings.TrimPrefix(base, "http://")
	case strings.HasPrefix(base, "wss://"), strings.HasPrefix(base, "ws://"):
		ws = base
	case base == "":
		ws = ""
	default:
		ws = "ws://" + base
	}
	return ws + "/ws?token=" + url.QueryEscape(c.Token())
}

// --- transport plumbing ----------------------------------------------------

var errNoServerURL = errors.New("ciphy: no server URL configured")

// doRaw performs one HTTP request against a fully-qualified URL and returns
// the response body on 2xx, or an *APIError (with the body decoded) otherwise.
func (c *Client) doRaw(ctx context.Context, hc *http.Client, method, fullURL string, body []byte, contentType string) ([]byte, error) {
	if c.BaseURL() == "" {
		return nil, errNoServerURL
	}
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, rdr)
	if err != nil {
		return nil, fmt.Errorf("ciphy: build request %s %s: %w", method, fullURL, err)
	}
	if body != nil && contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")
	if tok := c.Token(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ciphy: %s %s: %w", method, fullURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxJSONResponse))
	if err != nil {
		return nil, fmt.Errorf("ciphy: %s %s: read response: %w", method, fullURL, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, decodeAPIError(resp.StatusCode, method, fullURL, data)
	}
	return data, nil
}

func decodeAPIError(status int, method, fullPath string, data []byte) *APIError {
	var payload struct {
		Error string `json:"error"`
	}
	msg := ""
	if len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, &payload); err == nil {
			msg = payload.Error
		}
	}
	if msg == "" {
		// Some servers return plain text; keep a bounded excerpt.
		msg = strings.TrimSpace(string(data))
		if len(msg) > 256 {
			msg = msg[:256]
		}
	}
	return &APIError{StatusCode: status, Message: msg, Method: method, Path: fullPath}
}

// requestBytes runs a JSON request against an /api/v1 path and returns the
// raw success body.
func (c *Client) requestBytes(ctx context.Context, method, path string, body any) ([]byte, error) {
	var encoded []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("ciphy: encode request: %w", err)
		}
		encoded = b
	}
	return c.doRaw(ctx, c.httpClient, method, c.apiBase()+path, encoded, "application/json")
}

// request runs a JSON request and decodes the response into out (out may be
// nil, e.g. for DELETEs). See decodeJSON for envelope tolerance.
func (c *Client) request(ctx context.Context, method, path string, body, out any) error {
	data, err := c.requestBytes(ctx, method, path, body)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	return decodeJSON(data, out)
}

// decodeJSON decodes data into out. A direct unmarshal that populates out is
// the fast path; when the top-level object decodes to the zero value or
// errors (e.g. the payload is wrapped in {"message": {...}} or a list is
// wrapped in {"items": [...]}), common envelope keys are tried as a fallback.
func decodeJSON(data []byte, out any) error {
	trimmed := bytes.TrimSpace(data)
	if out == nil || len(trimmed) == 0 {
		return nil
	}
	directErr := json.Unmarshal(trimmed, out)
	isObject := trimmed[0] == '{'
	if directErr == nil && (!isObject || !isZeroValue(out)) {
		return nil
	}
	if err := unwrapEnvelope(trimmed, out); err == nil {
		return nil
	}
	if directErr != nil {
		return directErr
	}
	return nil // a legitimately empty object ("{}") — leave the zero value
}

func isZeroValue(out any) bool {
	v := reflect.ValueOf(out)
	if v.Kind() != reflect.Pointer || v.IsNil() {
		return false
	}
	return v.Elem().IsZero()
}

// unwrapEnvelope tries to decode a nested value out of an object payload.
func unwrapEnvelope(data []byte, out any) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	targetIsSlice := false
	if v := reflect.ValueOf(out); v.Kind() == reflect.Pointer && !v.IsNil() {
		targetIsSlice = v.Elem().Kind() == reflect.Slice
	}
	if targetIsSlice {
		for _, raw := range m {
			if t := bytes.TrimSpace(raw); len(t) > 0 && t[0] == '[' {
				if err := json.Unmarshal(raw, out); err == nil {
					return nil
				}
			}
		}
		return errors.New("ciphy: no array value in response envelope")
	}
	preferred := []string{"data", "result", "item", "message", "conversation", "user", "device", "file", "invite", "webhook", "report"}
	for _, k := range preferred {
		if raw, ok := m[k]; ok {
			if err := json.Unmarshal(raw, out); err == nil {
				return nil
			}
		}
	}
	if len(m) == 1 {
		for _, raw := range m {
			return json.Unmarshal(raw, out)
		}
	}
	return errors.New("ciphy: no recognisable value in response envelope")
}

func pathEscape(s string) string { return url.PathEscape(s) }

// --- auth & account ----------------------------------------------------------

// AuthResult is the register/login response: {token, user, device}.
type AuthResult struct {
	Token  string      `json:"token"`
	User   core.User   `json:"user"`
	Device core.Device `json:"device"`
}

type registerRequest struct {
	Username         string `json:"username"`
	DisplayName      string `json:"display_name"`
	Password         string `json:"password"`
	DeviceName       string `json:"device_name"`
	X25519PublicKey  string `json:"x25519_public_key"`
	Ed25519PublicKey string `json:"ed25519_public_key"`
	NoPassword       bool   `json:"no_password,omitempty"`
	ConnectSalt      string `json:"connect_salt,omitempty"`
	ConnectVerifier  string `json:"connect_verifier,omitempty"`
}

type loginRequest struct {
	Username         string `json:"username"`
	Password         string `json:"password"`
	DeviceName       string `json:"device_name"`
	X25519PublicKey  string `json:"x25519_public_key"`
	Ed25519PublicKey string `json:"ed25519_public_key"`
}

// Register creates an account and device, returning the session token. On
// success the client's token is updated.
func (c *Client) Register(ctx context.Context, username, displayName, password, deviceName, x25519Pub, ed25519Pub string) (*AuthResult, error) {
	return c.RegisterWithOptions(ctx, username, displayName, password, deviceName, x25519Pub, ed25519Pub, false, "", "")
}

// RegisterWithOptions registers with optional no-password public mode and an
// optional connect password (salt+verifier computed client-side via
// cryptoeng.NewRoomSalt/RoomCodeVerifier; the code itself never leaves the
// device).
func (c *Client) RegisterWithOptions(ctx context.Context, username, displayName, password, deviceName, x25519Pub, ed25519Pub string, noPassword bool, connectSalt, connectVerifier string) (*AuthResult, error) {
	var res AuthResult
	body := registerRequest{
		Username: username, DisplayName: displayName, Password: password, DeviceName: deviceName,
		X25519PublicKey: x25519Pub, Ed25519PublicKey: ed25519Pub,
		NoPassword: noPassword, ConnectSalt: connectSalt, ConnectVerifier: connectVerifier,
	}
	err := c.request(ctx, http.MethodPost, "/auth/register", body, &res)
	if err != nil {
		return nil, err
	}
	c.setToken(res.Token)
	return &res, nil
}

// Guest creates a temporary guest account (username guest-xxxxxx, expires
// server-side after 24h). The returned token is the only credential.
func (c *Client) Guest(ctx context.Context, deviceName, x25519Pub, ed25519Pub string) (*AuthResult, error) {
	var res AuthResult
	body := map[string]any{"device_name": deviceName, "x25519_public_key": x25519Pub, "ed25519_public_key": ed25519Pub}
	if err := c.request(ctx, http.MethodPost, "/auth/guest", body, &res); err != nil {
		return nil, err
	}
	c.setToken(res.Token)
	return &res, nil
}

// Login authenticates and registers (or reuses) a device, returning the
// session token. On success the client's token is updated.
func (c *Client) Login(ctx context.Context, username, password, deviceName, x25519Pub, ed25519Pub string) (*AuthResult, error) {
	var res AuthResult
	err := c.request(ctx, http.MethodPost, "/auth/login", loginRequest{
		Username:         username,
		Password:         password,
		DeviceName:       deviceName,
		X25519PublicKey:  x25519Pub,
		Ed25519PublicKey: ed25519Pub,
	}, &res)
	if err != nil {
		return nil, err
	}
	if res.Token != "" {
		c.setToken(res.Token)
	}
	return &res, nil
}

// Logout revokes the current session token server-side (best effort: the
// local token is cleared regardless of the outcome).
func (c *Client) Logout(ctx context.Context) error {
	err := c.request(ctx, http.MethodPost, "/auth/logout", nil, nil)
	c.setToken("")
	return err
}

// MeResponse is GET /me: the authenticated user plus their inbound hook token
// (empty until EnsureHookToken has been called).
type MeResponse struct {
	User      core.User `json:"user"`
	HookToken string    `json:"hook_token"`
}

// Me returns the authenticated user's profile. A server that returns the bare
// user object (no {"user": ...} wrapper) is also accepted.
func (c *Client) Me(ctx context.Context) (*MeResponse, error) {
	data, err := c.requestBytes(ctx, http.MethodGet, "/me", nil)
	if err != nil {
		return nil, err
	}
	var res MeResponse
	if err := decodeJSON(data, &res); err != nil {
		return nil, err
	}
	if res.User.ID == "" {
		var bare core.User
		if err := json.Unmarshal(data, &bare); err == nil && bare.ID != "" {
			res.User = bare
		}
	}
	if res.HookToken != "" {
		c.setHookToken(res.HookToken)
	}
	return &res, nil
}

// EnsureHookToken creates (or returns) the per-user inbound webhook token via
// POST /hooks/token, stores it on the client, and returns it. The response
// may carry it as {"token": ...} or {"hook_token": ...}.
func (c *Client) EnsureHookToken(ctx context.Context) (string, error) {
	data, err := c.requestBytes(ctx, http.MethodPost, "/hooks/token", map[string]any{})
	if err != nil {
		return "", err
	}
	var res struct {
		Token     string `json:"token"`
		HookToken string `json:"hook_token"`
	}
	if err := decodeJSON(data, &res); err != nil {
		return "", err
	}
	// decodeJSON may have unwrapped a single string value; handle that too.
	tok := res.Token
	if tok == "" {
		tok = res.HookToken
	}
	if tok == "" {
		var s string
		if err := json.Unmarshal(data, &s); err == nil {
			tok = s
		}
	}
	if tok != "" {
		c.setHookToken(tok)
	}
	return tok, nil
}

// Health probes GET /healthz. The contract lists the route at the server
// root; if that 404s the /api/v1-prefixed path is tried as a fallback, so
// either mount point works.
func (c *Client) Health(ctx context.Context) error {
	candidates := []string{c.rootBase() + "/healthz", c.apiBase() + "/healthz"}
	var firstErr error
	tried := make(map[string]bool)
	for _, u := range candidates {
		if tried[u] {
			continue
		}
		tried[u] = true
		if _, err := c.doRaw(ctx, c.httpClient, http.MethodGet, u, nil, ""); err == nil {
			return nil
		} else if firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// --- users & devices ---------------------------------------------------------

// UserDetail is GET /users/{id}: the public profile plus device public keys.
type UserDetail struct {
	User    core.PublicUser `json:"user"`
	Devices []core.Device   `json:"devices"`
}

// GetUser returns a user's public profile and devices. A server returning the
// bare public user (no devices) is also accepted.
func (c *Client) GetUser(ctx context.Context, id core.UserID) (*UserDetail, error) {
	data, err := c.requestBytes(ctx, http.MethodGet, "/users/"+pathEscape(string(id)), nil)
	if err != nil {
		return nil, err
	}
	var res UserDetail
	if err := decodeJSON(data, &res); err != nil {
		return nil, err
	}
	if res.User.ID == "" {
		var bare core.PublicUser
		if err := json.Unmarshal(data, &bare); err == nil && bare.ID != "" {
			res.User = bare
		}
	}
	return &res, nil
}

// SearchUsers searches users by username/display-name substring.
// SearchUsersEx searches users; when connectVerifier is non-empty,
// connect-protected users whose verifier matches are included.
func (c *Client) SearchUsersEx(ctx context.Context, q, connectVerifier string) ([]core.PublicUser, error) {
	path := "/users/search?q=" + url.QueryEscape(q)
	if connectVerifier != "" {
		path += "&connect_verifier=" + url.QueryEscape(connectVerifier)
	}
	var users []core.PublicUser
	if err := c.request(ctx, http.MethodGet, path, nil, &users); err != nil {
		return nil, err
	}
	return users, nil
}

// ConnectInfo is the public join metadata for a user (salt only, no verifier).
type ConnectInfo struct {
	UserID      core.UserID `json:"user_id"`
	Username    string      `json:"username"`
	ConnectSalt string      `json:"connect_salt"`
	Protected   bool        `json:"protected"`
}

// ConnectInfo fetches connect metadata for a username (no membership needed).
func (c *Client) ConnectInfo(ctx context.Context, username string) (*ConnectInfo, error) {
	var info ConnectInfo
	path := "/users/by-username/" + pathEscape(core.NormalizeUsername(username)) + "/connect-info"
	if err := c.request(ctx, http.MethodGet, path, nil, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// CreateDM finds-or-creates a DM, presenting a connect verifier when the
// target is connect-protected (empty string for unprotected users).
func (c *Client) CreateDM(ctx context.Context, userID core.UserID, codeVerifier string) (*core.Conversation, error) {
	var conv core.Conversation
	body := map[string]any{"user_id": userID}
	if codeVerifier != "" {
		body["code_verifier"] = codeVerifier
	}
	if err := c.request(ctx, http.MethodPost, "/conversations/dm", body, &conv); err != nil {
		return nil, err
	}
	return &conv, nil
}

func (c *Client) SearchUsers(ctx context.Context, q string) ([]core.PublicUser, error) {
	return c.SearchUsersEx(ctx, q, "")
}

// ListDevices lists the authenticated user's devices.
func (c *Client) ListDevices(ctx context.Context) ([]core.Device, error) {
	var devices []core.Device
	if err := c.request(ctx, http.MethodGet, "/devices", nil, &devices); err != nil {
		return nil, err
	}
	return devices, nil
}

// RegisterDevice registers an additional device (with its public keys) for
// the authenticated user.
func (c *Client) RegisterDevice(ctx context.Context, name, xpub, edpub string) (*core.Device, error) {
	var dev core.Device
	err := c.request(ctx, http.MethodPost, "/devices", map[string]any{
		"name":               name,
		"x25519_public_key":  xpub,
		"ed25519_public_key": edpub,
	}, &dev)
	if err != nil {
		return nil, err
	}
	return &dev, nil
}

// RevokeDevice revokes a device (and its tokens).
func (c *Client) RevokeDevice(ctx context.Context, id core.DeviceID) error {
	return c.request(ctx, http.MethodDelete, "/devices/"+pathEscape(string(id)), nil, nil)
}

// --- conversations -----------------------------------------------------------

// ListConversations lists conversations the authenticated user belongs to.
func (c *Client) ListConversations(ctx context.Context) ([]core.Conversation, error) {
	var convs []core.Conversation
	if err := c.request(ctx, http.MethodGet, "/conversations", nil, &convs); err != nil {
		return nil, err
	}
	return convs, nil
}

// GetConversation returns one conversation (including members when present).
func (c *Client) GetConversation(ctx context.Context, id core.ConversationID) (*core.Conversation, error) {
	var conv core.Conversation
	if err := c.request(ctx, http.MethodGet, "/conversations/"+pathEscape(string(id)), nil, &conv); err != nil {
		return nil, err
	}
	return &conv, nil
}

type createConversationRequest struct {
	Kind          string        `json:"kind"`
	Name          string        `json:"name,omitempty"`
	MemberUserIDs []core.UserID `json:"member_user_ids,omitempty"`
	E2EE          bool          `json:"e2ee"`
	Public        bool          `json:"public"`
}

// CreateConversation creates a conversation of the given kind ("dm", "group",
// "community", "channel", "room_public", "room_private" — see core kinds).
func (c *Client) CreateConversation(ctx context.Context, kind, name string, memberIDs []core.UserID, e2ee, public bool) (*core.Conversation, error) {
	var conv core.Conversation
	err := c.request(ctx, http.MethodPost, "/conversations", createConversationRequest{
		Kind: kind, Name: name, MemberUserIDs: memberIDs, E2EE: e2ee, Public: public,
	}, &conv)
	if err != nil {
		return nil, err
	}
	return &conv, nil
}

// FindOrCreateDM returns the DM conversation with userID, creating it when
// none exists yet.
func (c *Client) FindOrCreateDM(ctx context.Context, userID core.UserID) (*core.Conversation, error) {
	return c.CreateDM(ctx, userID, "")
}

// AddMember adds a user to a conversation. An empty role defaults to "member".
func (c *Client) AddMember(ctx context.Context, convID core.ConversationID, userID core.UserID, role string) error {
	if role == "" {
		role = core.RoleMember
	}
	return c.request(ctx, http.MethodPost, "/conversations/"+pathEscape(string(convID))+"/members",
		map[string]any{"user_id": userID, "role": role}, nil)
}

// RemoveMember removes a user from a conversation.
func (c *Client) RemoveMember(ctx context.Context, convID core.ConversationID, userID core.UserID) error {
	return c.request(ctx, http.MethodDelete,
		"/conversations/"+pathEscape(string(convID))+"/members/"+pathEscape(string(userID)), nil, nil)
}

// BanMember bans or unbans a member in a conversation.
func (c *Client) BanMember(ctx context.Context, convID core.ConversationID, userID core.UserID, banned bool) error {
	return c.request(ctx, http.MethodPost, "/conversations/"+pathEscape(string(convID))+"/ban",
		map[string]any{"user_id": userID, "banned": banned}, nil)
}

// CreateInvite creates an invite for a conversation. maxUses <= 0 means
// unlimited; expiresInHours <= 0 means no expiry (server defaults apply).
func (c *Client) CreateInvite(ctx context.Context, convID core.ConversationID, maxUses int, expiresInHours int) (*core.Invite, error) {
	var inv core.Invite
	err := c.request(ctx, http.MethodPost, "/conversations/"+pathEscape(string(convID))+"/invites",
		map[string]any{"max_uses": maxUses, "expires_in_hours": expiresInHours}, &inv)
	if err != nil {
		return nil, err
	}
	return &inv, nil
}

// JoinInvite joins the conversation addressed by an invite code.
func (c *Client) JoinInvite(ctx context.Context, code core.InviteCode) (*core.Conversation, error) {
	var conv core.Conversation
	err := c.request(ctx, http.MethodPost, "/invites/"+pathEscape(string(code))+"/join", nil, &conv)
	if err != nil {
		return nil, err
	}
	return &conv, nil
}

// --- messages ----------------------------------------------------------------

// SendOptions carries the optional fields of SendText.
type SendOptions struct {
	ReplyTo       core.MessageID
	ForwardedFrom core.MessageID
	FileIDs       []core.FileID
	ScheduledFor  *time.Time
	// ClientMsgID is the idempotency key; a fresh one is generated when empty.
	ClientMsgID string
	// Encrypted marks Body as ciphertext (see core.Message.Encrypted);
	// WrappedKeys maps deviceID -> wrapped per-message key.
	Encrypted   bool
	WrappedKeys map[string]string
}

// SendMessage POSTs m exactly as given (raw): the caller is responsible for
// ClientMsgID (the idempotency key), Kind, and — for E2EE — Body/WrappedKeys.
// The server-assigned message (with Seq) is returned.
func (c *Client) SendMessage(ctx context.Context, m core.Message) (*core.Message, error) {
	var sent core.Message
	if err := c.request(ctx, http.MethodPost, "/conversations/"+pathEscape(string(m.ConversationID))+"/messages", m, &sent); err != nil {
		return nil, err
	}
	return &sent, nil
}

// SendText builds a text message in convID and sends it. ClientMsgID is
// generated (core.NewID) when opts.ClientMsgID is empty, and mentions are
// extracted from the text via core.ExtractMentions (normalized usernames,
// de-duplicated; emails do not count).
func (c *Client) SendText(ctx context.Context, convID core.ConversationID, text string, opts SendOptions) (*core.Message, error) {
	clientMsgID := opts.ClientMsgID
	if clientMsgID == "" {
		clientMsgID = core.NewID()
	}
	m := core.Message{
		ConversationID: convID,
		ClientMsgID:    clientMsgID,
		Kind:           "text",
		Body:           text,
		Encrypted:      opts.Encrypted,
		WrappedKeys:    opts.WrappedKeys,
		ReplyTo:        opts.ReplyTo,
		ForwardedFrom:  opts.ForwardedFrom,
		FileIDs:        opts.FileIDs,
		Mentions:       core.ExtractMentions(text),
		ScheduledFor:   opts.ScheduledFor,
	}
	return c.SendMessage(ctx, m)
}

// ListMessages pages backwards through a conversation: messages with
// Seq < beforeSeq (0 = latest page), at most limit (server default when 0).
func (c *Client) ListMessages(ctx context.Context, convID core.ConversationID, beforeSeq int64, limit int) ([]core.Message, error) {
	q := url.Values{}
	if beforeSeq != 0 {
		q.Set("before_seq", fmt.Sprint(beforeSeq))
	}
	if limit != 0 {
		q.Set("limit", fmt.Sprint(limit))
	}
	path := "/conversations/" + pathEscape(string(convID)) + "/messages"
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	var msgs []core.Message
	if err := c.request(ctx, http.MethodGet, path, nil, &msgs); err != nil {
		return nil, err
	}
	return msgs, nil
}

// ListPinnedMessages returns pinned messages in a conversation (newest first).
func (c *Client) ListPinnedMessages(ctx context.Context, convID core.ConversationID, limit int) ([]core.Message, error) {
	q := url.Values{}
	q.Set("pinned", "1")
	if limit != 0 {
		q.Set("limit", fmt.Sprint(limit))
	}
	path := "/conversations/" + pathEscape(string(convID)) + "/messages?" + q.Encode()
	var msgs []core.Message
	if err := c.request(ctx, http.MethodGet, path, nil, &msgs); err != nil {
		return nil, err
	}
	return msgs, nil
}

// ListScheduled returns the caller's own not-yet-due scheduled messages.
func (c *Client) ListScheduled(ctx context.Context) ([]core.Message, error) {
	var msgs []core.Message
	if err := c.request(ctx, http.MethodGet, "/messages/scheduled", nil, &msgs); err != nil {
		return nil, err
	}
	return msgs, nil
}

// CancelScheduled clears a message's scheduled time (sender only).
func (c *Client) CancelScheduled(ctx context.Context, id core.MessageID) (*core.Message, error) {
	var m core.Message
	if err := c.request(ctx, http.MethodDelete, "/messages/"+pathEscape(string(id))+"/schedule", nil, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// SendTyping posts a typing-indicator frame for convID via the transport
// relay (server fans it out to other members over WebSocket/poll).
func (c *Client) SendTyping(ctx context.Context, convID core.ConversationID) error {
	ev := core.Event{
		Type:           "typing",
		ConversationID: convID,
		UserID:         c.Config().UserID,
		Timestamp:      time.Now(),
	}
	return c.request(ctx, http.MethodPost, "/transport/frame", ev, nil)
}

// ListPresence returns all known user presence rows.
func (c *Client) ListPresence(ctx context.Context) ([]core.Presence, error) {
	var out []core.Presence
	if err := c.request(ctx, http.MethodGet, "/presence", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// GetReadSeq returns the caller's read cursor (highest Seq read) for a conversation.
func (c *Client) GetReadSeq(ctx context.Context, convID core.ConversationID) (int64, error) {
	var resp struct {
		Seq int64 `json:"seq"`
	}
	if err := c.request(ctx, http.MethodGet, "/conversations/"+pathEscape(string(convID))+"/read", nil, &resp); err != nil {
		return 0, err
	}
	return resp.Seq, nil
}

// TestWebhook asks the server to deliver a synthetic webhook.test event to one of your webhooks.
func (c *Client) TestWebhook(ctx context.Context, id string) error {
	return c.request(ctx, http.MethodPost, "/webhooks/"+pathEscape(id)+"/test", nil, nil)
}

// AdminListAudit returns recent audit events (admin only, enforced server-side).
func (c *Client) AdminListAudit(ctx context.Context, limit int) ([]core.AuditEvent, error) {
	path := "/admin/audit"
	if limit > 0 {
		path += "?limit=" + fmt.Sprint(limit)
	}
	var out []core.AuditEvent
	if err := c.request(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// AdminListReports returns moderation reports (admin only).
func (c *Client) AdminListReports(ctx context.Context, status string) ([]core.Report, error) {
	path := "/admin/reports"
	if status != "" {
		path += "?status=" + url.QueryEscape(status)
	}
	var out []core.Report
	if err := c.request(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// AdminResolveReport sets a report's status (resolved|dismissed|open).
func (c *Client) AdminResolveReport(ctx context.Context, id, status string) error {
	return c.request(ctx, http.MethodPost, "/admin/reports/"+pathEscape(id)+"/resolve", map[string]any{"status": status}, nil)
}

// AdminSetUserDisabled disables/enables a user account (admin only).
func (c *Client) AdminSetUserDisabled(ctx context.Context, userID core.UserID, disabled bool) error {
	return c.request(ctx, http.MethodPost, "/admin/users/"+pathEscape(string(userID))+"/disable", map[string]any{"disabled": disabled}, nil)
}

// CodeInfo is the public join metadata for a code room (no verifier).
type CodeInfo struct {
	ConversationID core.ConversationID `json:"conversation_id"`
	Name           string              `json:"name"`
	CodeProtected  bool                `json:"code_protected"`
	CodeSalt       string              `json:"code_salt"`
}

// CreateCodeRoom creates a code-protected room. codeSalt/codeVerifier come
// from cryptoeng (NewRoomSalt/RoomCodeVerifier); the code itself never
// leaves this device.
func (c *Client) CreateCodeRoom(ctx context.Context, name, codeSalt, codeVerifier string, memberIDs []core.UserID) (*core.Conversation, error) {
	var conv core.Conversation
	body := map[string]any{
		"kind": core.KindCodeRoom, "name": name,
		"code_salt": codeSalt, "code_verifier": codeVerifier,
		"member_user_ids": memberIDs, "e2ee": false, "public": false,
	}
	if err := c.request(ctx, http.MethodPost, "/conversations", body, &conv); err != nil {
		return nil, err
	}
	return &conv, nil
}

// GetCodeInfo fetches join metadata (salt) for a code room without membership.
func (c *Client) GetCodeInfo(ctx context.Context, convID core.ConversationID) (*CodeInfo, error) {
	var info CodeInfo
	if err := c.request(ctx, http.MethodGet, "/conversations/"+pathEscape(string(convID))+"/code-info", nil, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// JoinCodeRoom joins a code room by presenting the code verifier proof.
func (c *Client) JoinCodeRoom(ctx context.Context, convID core.ConversationID, codeVerifier string) (*core.Conversation, error) {
	var conv core.Conversation
	body := map[string]any{"code_verifier": codeVerifier}
	if err := c.request(ctx, http.MethodPost, "/conversations/"+pathEscape(string(convID))+"/join-code", body, &conv); err != nil {
		return nil, err
	}
	return &conv, nil
}

// EditMessage replaces a message body (sender only).
func (c *Client) EditMessage(ctx context.Context, id core.MessageID, body string) error {
	return c.request(ctx, http.MethodPatch, "/messages/"+pathEscape(string(id)), map[string]any{"body": body}, nil)
}

// DeleteMessage soft-deletes a message (sender, or moderator+).
func (c *Client) DeleteMessage(ctx context.Context, id core.MessageID) error {
	return c.request(ctx, http.MethodDelete, "/messages/"+pathEscape(string(id)), nil, nil)
}

// PinMessage pins or unpins a message.
func (c *Client) PinMessage(ctx context.Context, id core.MessageID, pinned bool) error {
	return c.request(ctx, http.MethodPost, "/messages/"+pathEscape(string(id))+"/pin",
		map[string]any{"pinned": pinned}, nil)
}

// React adds an emoji reaction to a message.
func (c *Client) React(ctx context.Context, id core.MessageID, emoji string) error {
	return c.request(ctx, http.MethodPost, "/messages/"+pathEscape(string(id))+"/reactions",
		map[string]any{"emoji": emoji}, nil)
}

// Unreact removes the caller's emoji reaction from a message.
func (c *Client) Unreact(ctx context.Context, id core.MessageID, emoji string) error {
	path := "/messages/" + pathEscape(string(id)) + "/reactions?emoji=" + url.QueryEscape(emoji)
	return c.request(ctx, http.MethodDelete, path, nil, nil)
}

// MarkRead records read progress (highest Seq read) in a conversation.
func (c *Client) MarkRead(ctx context.Context, convID core.ConversationID, seq int64) error {
	return c.request(ctx, http.MethodPost, "/conversations/"+pathEscape(string(convID))+"/read",
		map[string]any{"seq": seq}, nil)
}

// SearchMessages searches messages visible to the authenticated user.
//
// Route note: the interface contract lists search as
// GET /conversations/{id}/messages/search, but this binding signature carries
// no conversation ID (matching store.SearchMessages' per-user search), so the
// global route GET /messages/search?q= is used.
func (c *Client) SearchMessages(ctx context.Context, q string) ([]core.Message, error) {
	path := "/messages/search?q=" + url.QueryEscape(q)
	var msgs []core.Message
	if err := c.request(ctx, http.MethodGet, path, nil, &msgs); err != nil {
		return nil, err
	}
	return msgs, nil
}

// SaveMessage adds a message to the caller's saved list.
func (c *Client) SaveMessage(ctx context.Context, id core.MessageID) error {
	return c.request(ctx, http.MethodPost, "/messages/"+pathEscape(string(id))+"/save", nil, nil)
}

// UnsaveMessage removes a message from the caller's saved list.
func (c *Client) UnsaveMessage(ctx context.Context, id core.MessageID) error {
	return c.request(ctx, http.MethodDelete, "/messages/"+pathEscape(string(id))+"/save", nil, nil)
}

// Unsave is an alias for UnsaveMessage.
func (c *Client) Unsave(ctx context.Context, id core.MessageID) error {
	return c.UnsaveMessage(ctx, id)
}

// ListSaved lists the caller's saved messages.
func (c *Client) ListSaved(ctx context.Context) ([]core.Message, error) {
	var msgs []core.Message
	if err := c.request(ctx, http.MethodGet, "/saved", nil, &msgs); err != nil {
		return nil, err
	}
	return msgs, nil
}

// Bookmark adds a message to the caller's bookmarks.
func (c *Client) Bookmark(ctx context.Context, id core.MessageID) error {
	return c.request(ctx, http.MethodPost, "/messages/"+pathEscape(string(id))+"/bookmark", nil, nil)
}

// BookmarkMessage is an alias for Bookmark.
func (c *Client) BookmarkMessage(ctx context.Context, id core.MessageID) error {
	return c.Bookmark(ctx, id)
}

// Unbookmark removes a message from the caller's bookmarks
// (DELETE /messages/{id}/bookmark, symmetric with save).
func (c *Client) Unbookmark(ctx context.Context, id core.MessageID) error {
	return c.request(ctx, http.MethodDelete, "/messages/"+pathEscape(string(id))+"/bookmark", nil, nil)
}

// UnbookmarkMessage is an alias for Unbookmark.
func (c *Client) UnbookmarkMessage(ctx context.Context, id core.MessageID) error {
	return c.Unbookmark(ctx, id)
}

// ListBookmarks lists the caller's bookmarked messages.
func (c *Client) ListBookmarks(ctx context.Context) ([]core.Message, error) {
	var msgs []core.Message
	if err := c.request(ctx, http.MethodGet, "/bookmarks", nil, &msgs); err != nil {
		return nil, err
	}
	return msgs, nil
}

// --- social graph, moderation, presence, webhooks ----------------------------

// Block blocks a user.
func (c *Client) Block(ctx context.Context, userID core.UserID) error {
	return c.request(ctx, http.MethodPost, "/blocks", map[string]any{"user_id": userID}, nil)
}

// Unblock removes a block.
func (c *Client) Unblock(ctx context.Context, userID core.UserID) error {
	return c.request(ctx, http.MethodDelete, "/blocks/"+pathEscape(string(userID)), nil, nil)
}

// ListBlocked lists the users the caller has blocked. The contract's store
// returns bare IDs; servers that return public-user objects (or {"user_id"}
// rows) are also accepted and projected to IDs.
func (c *Client) ListBlocked(ctx context.Context) ([]core.UserID, error) {
	data, err := c.requestBytes(ctx, http.MethodGet, "/blocks", nil)
	if err != nil {
		return nil, err
	}
	var ids []core.UserID
	if err := decodeJSON(data, &ids); err == nil && len(ids) > 0 {
		return ids, nil
	} else if err == nil && len(bytes.TrimSpace(data)) > 0 && bytes.TrimSpace(data)[0] == '[' {
		return ids, nil // legitimately empty list
	}
	var users []core.PublicUser
	if err := decodeJSON(data, &users); err == nil && len(users) > 0 {
		out := make([]core.UserID, 0, len(users))
		for _, u := range users {
			out = append(out, u.ID)
		}
		return out, nil
	}
	var rows []struct {
		UserID core.UserID `json:"user_id"`
		ID     core.UserID `json:"id"`
	}
	if err := decodeJSON(data, &rows); err != nil {
		return nil, err
	}
	out := make([]core.UserID, 0, len(rows))
	for _, r := range rows {
		if r.UserID != "" {
			out = append(out, r.UserID)
		} else {
			out = append(out, r.ID)
		}
	}
	return out, nil
}

// Report files a moderation report. targetType is "user", "message", or
// "conversation" (core.Report).
func (c *Client) Report(ctx context.Context, targetType, targetID, reason string) error {
	return c.request(ctx, http.MethodPost, "/reports", map[string]any{
		"target_type": targetType,
		"target_id":   targetID,
		"reason":      reason,
	}, nil)
}

// SetPresence sets the caller's presence status ("online", "away", "dnd",
// "offline") via REST (independent of the WebSocket connection).
func (c *Client) SetPresence(ctx context.Context, status string) error {
	return c.request(ctx, http.MethodPut, "/presence", map[string]any{"status": status}, nil)
}

// CreateWebhook registers an outbound webhook. secret may be empty (the
// server generates one; it is never returned after creation). Events are
// e.g. "message.created", "file.uploaded".
func (c *Client) CreateWebhook(ctx context.Context, url string, events []string, secret string) (*core.Webhook, error) {
	body := map[string]any{"url": url, "events": events}
	if secret != "" {
		body["secret"] = secret
	}
	var wh core.Webhook
	if err := c.request(ctx, http.MethodPost, "/webhooks", body, &wh); err != nil {
		return nil, err
	}
	return &wh, nil
}

// ListWebhooks lists the caller's outbound webhooks.
func (c *Client) ListWebhooks(ctx context.Context) ([]core.Webhook, error) {
	var hooks []core.Webhook
	if err := c.request(ctx, http.MethodGet, "/webhooks", nil, &hooks); err != nil {
		return nil, err
	}
	return hooks, nil
}

// DeleteWebhook removes an outbound webhook by ID.
func (c *Client) DeleteWebhook(ctx context.Context, id string) error {
	return c.request(ctx, http.MethodDelete, "/webhooks/"+pathEscape(id), nil, nil)
}
