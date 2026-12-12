// Authentication: Argon2id password verification (via internal/cryptoeng),
// SHA-256-hashed opaque bearer tokens, device registration/reuse, and the
// bearer auth middleware used by every non-public route.
//
// Token model: the client receives a 32-byte random hex token exactly
// once (register/login). The server stores only hex(sha256(token)) via
// store.CreateToken, per docs/architecture/interface-contract.md.
// Revoked or expired tokens, and tokens whose device was revoked, yield
// 401; a disabled account yields 403.
package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/Bvesroy/ciphy/internal/cryptoeng"
)

// ASSUMED cryptoeng signatures (security-hardener owns internal/cryptoeng;
// these are the conventional shapes — adjust this one file at integration
// if the landed package differs):
//   HashPassword(password string) (string, error)
//   VerifyPassword(encodedHash, password string) bool

type authContextKey struct{}

type authInfo struct {
	User      *core.User
	DeviceID  core.DeviceID
	TokenHash string
}

func tokenHashOf(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

func newBearerToken() (string, string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", "", err
	}
	raw := hex.EncodeToString(b[:])
	return raw, tokenHashOf(raw), nil
}

func authFromRequest(r *http.Request) *authInfo {
	if v := r.Context().Value(authContextKey{}); v != nil {
		if ai, ok := v.(*authInfo); ok {
			return ai
		}
	}
	return nil
}

func currentUser(r *http.Request) *core.User {
	if ai := authFromRequest(r); ai != nil {
		return ai.User
	}
	return nil
}

func currentUserID(r *http.Request) core.UserID {
	if u := currentUser(r); u != nil {
		return u.ID
	}
	return ""
}

// requireAuth is the bearer middleware for HTTP routes: Authorization
// header only.
func (s *Server) requireAuth(next http.Handler) http.Handler {
	return s.authMiddleware(next, false)
}

// requireAuthQuery additionally accepts ?token= (WebSocket handshakes
// cannot set headers from browsers).
func (s *Server) requireAuthQuery(next http.Handler) http.Handler {
	return s.authMiddleware(next, true)
}

func (s *Server) authMiddleware(next http.Handler, allowQuery bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ai, err := s.authenticate(r, allowQuery)
		if err != nil {
			writeErrorResponse(w, err)
			return
		}
		ctx := context.WithValue(r.Context(), authContextKey{}, ai)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) authenticate(r *http.Request, allowQuery bool) (*authInfo, error) {
	raw := bearerTokenFromRequest(r, allowQuery)
	if raw == "" {
		return nil, fmt.Errorf("%w: missing bearer token", core.ErrUnauthorized)
	}
	hash := tokenHashOf(raw)
	userID, deviceID, expiresAt, err := s.store.GetToken(r.Context(), hash)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid token", core.ErrUnauthorized)
	}
	if !expiresAt.IsZero() && time.Now().After(expiresAt) {
		_ = s.store.RevokeToken(r.Context(), hash)
		return nil, fmt.Errorf("%w: token expired", core.ErrUnauthorized)
	}
	user, err := s.store.GetUserByID(r.Context(), userID)
	if err != nil || user == nil {
		return nil, fmt.Errorf("%w: invalid token", core.ErrUnauthorized)
	}
	if user.DisabledAt != nil {
		return nil, fmt.Errorf("%w: account disabled", core.ErrForbidden)
	}
	if guestExpired(user, time.Now()) {
		return nil, fmt.Errorf("%w: temporary account expired", core.ErrUnauthorized)
	}
	if deviceID != "" {
		dev, derr := s.store.GetDevice(r.Context(), deviceID)
		if derr != nil || dev == nil || dev.RevokedAt != nil {
			return nil, fmt.Errorf("%w: device revoked", core.ErrUnauthorized)
		}
	}
	return &authInfo{User: user, DeviceID: deviceID, TokenHash: hash}, nil
}

func bearerTokenFromRequest(r *http.Request, allowQuery bool) string {
	if h := r.Header.Get("Authorization"); h != "" {
		parts := strings.Fields(h)
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			return parts[1]
		}
		if len(parts) == 1 && parts[0] != "" {
			return parts[0]
		}
	}
	if allowQuery {
		return r.URL.Query().Get("token")
	}
	return ""
}

func (s *Server) checkAuthRateLimit(w http.ResponseWriter, r *http.Request) bool {
	ok, retry := s.authLimiter.allow("ip:" + clientIP(r))
	if !ok {
		if retry > 0 {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", int(retry.Seconds())+1))
		}
		writeErrorResponse(w, fmt.Errorf("%w: too many authentication attempts", core.ErrRateLimited))
		return false
	}
	return true
}

// --- register / login ----------------------------------------------------

type registerRequest struct {
	Username         string `json:"username"`
	DisplayName      string `json:"display_name"`
	Password         string `json:"password"`
	DeviceName       string `json:"device_name"`
	X25519PublicKey  string `json:"x25519_public_key"`
	Ed25519PublicKey string `json:"ed25519_public_key"`
	// NoPassword marks a public throwaway account (password must be empty;
	// the issued token is the only credential). ConnectSalt/ConnectVerifier
	// are the optional connect password: both-or-neither, 32 lowercase hex
	// salt + 64 hex verifier (SHA256(salt||code), computed client-side).
	NoPassword      bool   `json:"no_password"`
	ConnectSalt     string `json:"connect_salt"`
	ConnectVerifier string `json:"connect_verifier"`
}

type loginRequest struct {
	Username         string `json:"username"`
	Password         string `json:"password"`
	DeviceName       string `json:"device_name"`
	X25519PublicKey  string `json:"x25519_public_key"`
	Ed25519PublicKey string `json:"ed25519_public_key"`
}

type authResponse struct {
	Token  string       `json:"token"`
	User   *core.User   `json:"user"`
	Device *core.Device `json:"device"`
}

var usernameRE = regexp.MustCompile(`^[a-z0-9_.\-]{3,32}$`)

func validateUsername(username string) (string, error) {
	normalized := core.NormalizeUsername(username)
	if !usernameRE.MatchString(normalized) {
		return "", fmt.Errorf("%w: username must be 3-32 chars of [a-z0-9_.-]", core.ErrValidation)
	}
	return normalized, nil
}

func validateCredentials(username, password string) (string, error) {
	normalized, err := validateUsername(username)
	if err != nil {
		return "", err
	}
	if len(password) < 10 {
		return "", fmt.Errorf("%w: password must be at least 10 characters", core.ErrValidation)
	}
	return normalized, nil
}

// validateConnectCredentials normalizes an optional connect salt/verifier
// pair: both-or-neither, salt 32 lowercase hex, verifier 64 hex (stored
// lowercased). Empty pair (unprotected account) returns ("", "", nil).
func validateConnectCredentials(salt, verifier string) (string, string, error) {
	salt = strings.TrimSpace(salt)
	verifier = strings.TrimSpace(verifier)
	if (salt == "") != (verifier == "") {
		return "", "", fmt.Errorf("%w: connect_salt and connect_verifier must be provided together", core.ErrValidation)
	}
	if salt == "" {
		return "", "", nil
	}
	if !isLowerHexOfLen(salt, 32) {
		return "", "", fmt.Errorf("%w: connect_salt must be 32 lowercase hex chars", core.ErrValidation)
	}
	if !isHexOfLen(verifier, 64) {
		return "", "", fmt.Errorf("%w: connect_verifier must be 64 hex chars", core.ErrValidation)
	}
	return salt, strings.ToLower(verifier), nil
}

// randomPasswordHash hashes 32 crypto/rand bytes (hex-encoded) so a
// no-password/guest account has no usable password anyone could present.
func randomPasswordHash() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate random password: %w", err)
	}
	return cryptoeng.HashPassword(hex.EncodeToString(b[:]))
}

// guestExpired reports whether u is a guest past its expiry instant.
func guestExpired(u *core.User, now time.Time) bool {
	return u != nil && u.Guest && u.GuestExpiresAt != nil && now.After(*u.GuestExpiresAt)
}

// issueToken mints a bearer token for (user, device) and persists its hash.
func (s *Server) issueToken(ctx context.Context, userID core.UserID, deviceID core.DeviceID) (string, error) {
	raw, hash, err := newBearerToken()
	if err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	expires := time.Now().Add(s.cfg.TokenTTL)
	if err := s.store.CreateToken(ctx, userID, deviceID, hash, expires); err != nil {
		return "", fmt.Errorf("store token: %w", err)
	}
	return raw, nil
}

// findOrCreateDeviceByPubkey reuses a non-revoked device with the same
// X25519 (preferred) or Ed25519 public key, else a same-named keyless
// device, else creates a new device. Used at login and by POST /devices.
func (s *Server) findOrCreateDeviceByPubkey(ctx context.Context, userID core.UserID, name, x25519, ed25519 string) (*core.Device, bool, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "default"
	}
	existing, err := s.store.ListDevicesByUser(ctx, userID)
	if err == nil {
		for i := range existing {
			d := &existing[i]
			if d.RevokedAt != nil {
				continue
			}
			if x25519 != "" && d.X25519PublicKey == x25519 {
				return d, false, nil
			}
			if x25519 == "" && ed25519 != "" && d.Ed25519PublicKey == ed25519 {
				return d, false, nil
			}
		}
		// Keyless reuse: same device name and no keys presented.
		if x25519 == "" && ed25519 == "" {
			for i := range existing {
				d := &existing[i]
				if d.RevokedAt == nil && d.Name == name {
					return d, false, nil
				}
			}
		}
	}
	dev := &core.Device{
		ID:               core.DeviceID(core.NewID()),
		UserID:           userID,
		Name:             name,
		X25519PublicKey:  x25519,
		Ed25519PublicKey: ed25519,
		CreatedAt:        time.Now(),
	}
	if err := s.store.CreateDevice(ctx, dev); err != nil {
		return nil, false, err
	}
	return dev, true, nil
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuthRateLimit(w, r) {
		return
	}
	var req registerRequest
	if !decodeJSONBody(w, r, &req, 64<<10) {
		return
	}
	username, err := validateUsername(req.Username)
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	if req.NoPassword {
		if req.Password != "" {
			writeErrorResponse(w, fmt.Errorf("%w: password must be empty when no_password is true", core.ErrValidation))
			return
		}
	} else if _, verr := validateCredentials(req.Username, req.Password); verr != nil {
		writeErrorResponse(w, verr)
		return
	}
	connectSalt, connectVerifier, cerr := validateConnectCredentials(req.ConnectSalt, req.ConnectVerifier)
	if cerr != nil {
		writeErrorResponse(w, cerr)
		return
	}
	ctx := r.Context()
	if existing, err := s.store.GetUserByUsername(ctx, username); err == nil && existing != nil {
		writeErrorResponse(w, fmt.Errorf("%w: username already taken", core.ErrConflict))
		return
	}
	displayName := strings.TrimSpace(req.DisplayName)
	if displayName == "" {
		displayName = username
	}
	if len([]rune(displayName)) > 64 {
		writeErrorResponse(w, fmt.Errorf("%w: display_name too long", core.ErrValidation))
		return
	}
	// First user on the server, or an explicitly listed admin username,
	// becomes a platform admin ("admin" role).
	role := "user"
	if s.adminSet[username] {
		role = "admin"
	} else if users, serr := s.store.SearchUsers(ctx, "", 1); serr == nil && len(users) == 0 {
		role = "admin"
	}
	var hash string
	if req.NoPassword {
		hash, err = randomPasswordHash()
	} else {
		hash, err = cryptoeng.HashPassword(req.Password)
	}
	if err != nil {
		writeErrorResponse(w, fmt.Errorf("hash password: %w", err))
		return
	}
	user := &core.User{
		ID:              core.UserID(core.NewID()),
		Username:        username,
		DisplayName:     displayName,
		Role:            role,
		PasswordHash:    hash,
		CreatedAt:       time.Now(),
		NoPassword:      req.NoPassword,
		ConnectSalt:     connectSalt,
		ConnectVerifier: connectVerifier,
	}
	if err := s.store.CreateUser(ctx, user); err != nil {
		if statusForError(err) == http.StatusConflict || strings.Contains(strings.ToLower(err.Error()), "already exists") {
			writeErrorResponse(w, fmt.Errorf("%w: username already taken", core.ErrConflict))
			return
		}
		writeErrorResponse(w, err)
		return
	}
	device, _, err := s.findOrCreateDeviceByPubkey(ctx, user.ID, req.DeviceName, req.X25519PublicKey, req.Ed25519PublicKey)
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	token, err := s.issueToken(ctx, user.ID, device.ID)
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	s.audit(ctx, user.ID, "user.register", string(user.ID), "username="+username+" role="+role)
	writeJSONResponse(w, http.StatusCreated, authResponse{Token: token, User: user, Device: device})
}

// handleGuest creates a temporary guest account (24h, token-only).
func (s *Server) handleGuest(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuthRateLimit(w, r) {
		return
	}
	var req struct {
		DeviceName       string `json:"device_name"`
		X25519PublicKey  string `json:"x25519_public_key"`
		Ed25519PublicKey string `json:"ed25519_public_key"`
	}
	if !decodeJSONBody(w, r, &req, 64<<10) {
		return
	}
	ctx := r.Context()
	hash, err := randomPasswordHash()
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	var user *core.User
	for attempt := 0; attempt < 5 && user == nil; attempt++ {
		suffix, serr := randomGuestSuffix()
		if serr != nil {
			writeErrorResponse(w, serr)
			return
		}
		name := "guest-" + suffix
		if existing, gerr := s.store.GetUserByUsername(ctx, name); gerr == nil && existing != nil {
			continue
		}
		now := time.Now()
		exp := now.Add(24 * time.Hour)
		u := &core.User{
			ID: core.UserID(core.NewID()), Username: name, DisplayName: "Guest",
			Role: "user", PasswordHash: hash, CreatedAt: now,
			Guest: true, GuestExpiresAt: &exp, NoPassword: true,
		}
		if cerr := s.store.CreateUser(ctx, u); cerr == nil {
			user = u
		} else if statusForError(cerr) != http.StatusConflict {
			writeErrorResponse(w, cerr)
			return
		}
	}
	if user == nil {
		writeErrorResponse(w, fmt.Errorf("generate guest username: collision retry exhausted"))
		return
	}
	device, _, err := s.findOrCreateDeviceByPubkey(ctx, user.ID, req.DeviceName, req.X25519PublicKey, req.Ed25519PublicKey)
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	token, err := s.issueToken(ctx, user.ID, device.ID)
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	s.audit(ctx, user.ID, "user.guest", string(user.ID), "username="+user.Username)
	writeJSONResponse(w, http.StatusCreated, authResponse{Token: token, User: user, Device: device})
}

const guestSuffixAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

func randomGuestSuffix() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate guest suffix: %w", err)
	}
	out := make([]byte, 6)
	for i, v := range b {
		out[i] = guestSuffixAlphabet[int(v)%len(guestSuffixAlphabet)]
	}
	return string(out), nil
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuthRateLimit(w, r) {
		return
	}
	var req loginRequest
	if !decodeJSONBody(w, r, &req, 64<<10) {
		return
	}
	username := core.NormalizeUsername(req.Username)
	if username == "" || req.Password == "" {
		writeErrorResponse(w, fmt.Errorf("%w: invalid credentials", core.ErrUnauthorized))
		return
	}
	ctx := r.Context()
	user, err := s.store.GetUserByUsername(ctx, username)
	if err != nil || user == nil {
		// Uniform failure: do not reveal whether the username exists.
		writeErrorResponse(w, fmt.Errorf("%w: invalid credentials", core.ErrUnauthorized))
		return
	}
	if user.NoPassword {
		writeErrorResponse(w, fmt.Errorf("%w: this account has no password (public/temporary account); sign in on a device where you are already logged in", core.ErrUnauthorized))
		return
	}
	if guestExpired(user, time.Now()) {
		writeErrorResponse(w, fmt.Errorf("%w: temporary account expired", core.ErrUnauthorized))
		return
	}
	if !cryptoeng.VerifyPassword(req.Password, user.PasswordHash) {
		writeErrorResponse(w, fmt.Errorf("%w: invalid credentials", core.ErrUnauthorized))
		return
	}
	if user.DisabledAt != nil {
		writeErrorResponse(w, fmt.Errorf("%w: account disabled", core.ErrForbidden))
		return
	}
	device, _, err := s.findOrCreateDeviceByPubkey(ctx, user.ID, req.DeviceName, req.X25519PublicKey, req.Ed25519PublicKey)
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	token, err := s.issueToken(ctx, user.ID, device.ID)
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	s.audit(ctx, user.ID, "user.login", string(user.ID), "device="+string(device.ID))
	writeJSONResponse(w, http.StatusOK, authResponse{Token: token, User: user, Device: device})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	ai := authFromRequest(r)
	if ai != nil && ai.TokenHash != "" {
		_ = s.store.RevokeToken(r.Context(), ai.TokenHash)
		s.audit(r.Context(), ai.User.ID, "user.logout", string(ai.User.ID), "")
	}
	writeJSONResponse(w, http.StatusOK, map[string]any{"status": "ok"})
}

type meResponse struct {
	*core.User
	HasHookToken bool `json:"has_hook_token"`
	// hook_token is deliberately NOT exposed here: the store keeps only
	// its SHA-256 hash, so the raw value cannot be returned again. It is
	// issued once by POST /hooks/token (see webhooks.go).
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if user == nil {
		writeErrorResponse(w, fmt.Errorf("%w: missing bearer token", core.ErrUnauthorized))
		return
	}
	writeJSONResponse(w, http.StatusOK, meResponse{User: user, HasHookToken: s.hooks.has(user.ID)})
}

// --- devices -------------------------------------------------------------

func nonRevokedDevices(devices []core.Device) []core.Device {
	out := make([]core.Device, 0, len(devices))
	for _, d := range devices {
		if d.RevokedAt == nil {
			out = append(out, d)
		}
	}
	return out
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	devices, err := s.store.ListDevicesByUser(r.Context(), currentUserID(r))
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	writeJSONResponse(w, http.StatusOK, nonRevokedDevices(devices))
}

type createDeviceRequest struct {
	Name             string `json:"name"`
	X25519PublicKey  string `json:"x25519_public_key"`
	Ed25519PublicKey string `json:"ed25519_public_key"`
}

func (s *Server) handleCreateDevice(w http.ResponseWriter, r *http.Request) {
	var req createDeviceRequest
	if !decodeJSONBody(w, r, &req, 64<<10) {
		return
	}
	ctx := r.Context()
	device, created, err := s.findOrCreateDeviceByPubkey(ctx, currentUserID(r), req.Name, req.X25519PublicKey, req.Ed25519PublicKey)
	if err != nil {
		writeErrorResponse(w, err)
		return
	}
	status := http.StatusCreated
	if !created {
		status = http.StatusOK
	}
	s.audit(ctx, currentUserID(r), "device.register", string(device.ID), "name="+device.Name)
	writeJSONResponse(w, status, device)
}

func (s *Server) handleRevokeDevice(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	deviceID := core.DeviceID(r.PathValue("id"))
	dev, err := s.store.GetDevice(ctx, deviceID)
	if err != nil || dev == nil {
		writeErrorResponse(w, fmt.Errorf("%w: device not found", core.ErrNotFound))
		return
	}
	if dev.UserID != currentUserID(r) {
		writeErrorResponse(w, fmt.Errorf("%w: device belongs to another user", core.ErrForbidden))
		return
	}
	if err := s.store.RevokeDevice(ctx, deviceID); err != nil {
		writeErrorResponse(w, err)
		return
	}
	// Revoke sessions bound to this device so the revoked device's tokens
	// stop working immediately (middleware also re-checks device state).
	_ = s.store.RevokeDeviceTokens(ctx, deviceID)
	s.audit(ctx, currentUserID(r), "device.revoke", string(deviceID), "")
	writeJSONResponse(w, http.StatusOK, map[string]any{"status": "ok", "device_id": string(deviceID)})
}
