package cryptoeng

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Pairing payloads bootstrap a new device: they are shown as a QR/code and
// carry the server URL, the new device's ID and X25519 public key, a
// short-lived 6-digit verification code, and an expiry. The payload itself
// contains no secret (the code is verified server-side); expiry freshness
// is the caller's/server's check, not DecodePairing's, so decoding never
// rejects an otherwise well-formed payload merely for being old.
// Note a 6-digit code has under 20 bits of entropy: it is only safe with
// short expiry and server-side rate limiting/attempt caps.
type PairingPayload struct {
	ServerURL       string    `json:"server_url"`
	DeviceID        string    `json:"device_id"`
	X25519PublicKey string    `json:"x25519_public_key"`
	Code            string    `json:"code"`
	ExpiresAt       time.Time `json:"expires_at"`
}

// maxPairingEncoded bounds DecodePairing input; a real payload is a few
// hundred bytes, so anything larger is garbage or a memory-DoS attempt.
const maxPairingEncoded = 8192

// EncodePairing validates p and returns JSON → base64url (raw, unpadded).
func EncodePairing(p *PairingPayload) (string, error) {
	if p == nil {
		return "", errors.New("cryptoeng: nil pairing payload")
	}
	if err := validatePairing(p); err != nil {
		return "", err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("cryptoeng: encode pairing payload: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

// DecodePairing reverses EncodePairing. Both padded and raw base64url are
// accepted. The decoded payload is re-validated, so a tampered or
// hand-crafted payload with a bad URL, bad public key or malformed code is
// rejected rather than trusted. For interoperability, JSON field names in
// either snake_case (server_url) or Go style (ServerURL) are accepted.
func DecodePairing(s string) (*PairingPayload, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxPairingEncoded {
		return nil, errors.New("cryptoeng: invalid pairing payload encoding")
	}
	data, err := decodePairingBase64(s)
	if err != nil {
		return nil, fmt.Errorf("cryptoeng: invalid pairing payload encoding: %w", err)
	}
	if len(data) > maxPairingEncoded {
		return nil, errors.New("cryptoeng: pairing payload too large")
	}
	p, err := unmarshalPairing(data)
	if err != nil {
		return nil, fmt.Errorf("cryptoeng: invalid pairing payload: %w", err)
	}
	if err := validatePairing(p); err != nil {
		return nil, err
	}
	return p, nil
}

func decodePairingBase64(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("not base64")
}

// unmarshalPairing accepts both the snake_case wire names emitted by
// EncodePairing and the Go field names.
func unmarshalPairing(data []byte) (*PairingPayload, error) {
	var snake PairingPayload
	if err := json.Unmarshal(data, &snake); err != nil {
		return nil, err
	}
	var pascal struct {
		ServerURL       string
		DeviceID        string
		X25519PublicKey string
		Code            string
		ExpiresAt       time.Time
	}
	if err := json.Unmarshal(data, &pascal); err != nil {
		return nil, err
	}
	p := snake
	if p.ServerURL == "" {
		p.ServerURL = pascal.ServerURL
	}
	if p.DeviceID == "" {
		p.DeviceID = pascal.DeviceID
	}
	if p.X25519PublicKey == "" {
		p.X25519PublicKey = pascal.X25519PublicKey
	}
	if p.Code == "" {
		p.Code = pascal.Code
	}
	if p.ExpiresAt.IsZero() {
		p.ExpiresAt = pascal.ExpiresAt
	}
	return &p, nil
}

// validatePairing enforces the payload invariants at the trust boundary.
// ServerURL and DeviceID are required; the public key and code, when
// present, must be well-formed (a payload without them encodes/decodes but
// carries no usable key material).
func validatePairing(p *PairingPayload) error {
	if strings.TrimSpace(p.ServerURL) == "" {
		return errors.New("cryptoeng: pairing payload missing server URL")
	}
	if err := validateServerURL(p.ServerURL); err != nil {
		return err
	}
	if strings.TrimSpace(p.DeviceID) == "" {
		return errors.New("cryptoeng: pairing payload missing device ID")
	}
	if p.X25519PublicKey != "" {
		if _, err := DecodePub(p.X25519PublicKey); err != nil {
			return fmt.Errorf("cryptoeng: pairing payload: invalid X25519 public key: %w", err)
		}
	}
	if p.Code != "" && !isSixDigitCode(p.Code) {
		return errors.New("cryptoeng: pairing payload: code must be exactly 6 digits")
	}
	return nil
}

func validateServerURL(s string) error {
	for _, r := range s {
		if r <= ' ' || r == 0x7f {
			return errors.New("cryptoeng: pairing payload: server URL contains whitespace/control characters")
		}
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("cryptoeng: pairing payload: invalid server URL: %w", err)
	}
	if u.User != nil {
		return errors.New("cryptoeng: pairing payload: server URL must not contain credentials")
	}
	switch u.Scheme {
	case "":
		// Bare host/path form (e.g. "localhost:8080" parses with an
		// opaque part) is tolerated; emptiness is checked by caller.
		if u.Host == "" && u.Path == "" && u.Opaque == "" {
			return errors.New("cryptoeng: pairing payload: invalid server URL")
		}
	case "http", "https", "ws", "wss":
		if u.Host == "" {
			return errors.New("cryptoeng: pairing payload: server URL missing host")
		}
	default:
		return fmt.Errorf("cryptoeng: pairing payload: unsupported server URL scheme %q", u.Scheme)
	}
	return nil
}

func isSixDigitCode(s string) bool {
	if len(s) != 6 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// NewPairingCode returns a uniformly random zero-padded 6-digit code
// ("000000"–"999999") drawn from crypto/rand. Rejection sampling avoids
// modulo bias.
func NewPairingCode() (string, error) {
	const bound = 1_000_000
	// Largest multiple of bound below 2^32; draws >= limit are rejected.
	const limit = (1 << 32) - ((1 << 32) % bound)
	var buf [4]byte
	for {
		if _, err := rand.Read(buf[:]); err != nil {
			return "", fmt.Errorf("cryptoeng: generate pairing code: %w", err)
		}
		n := binary.BigEndian.Uint32(buf[:])
		if n >= limit {
			continue
		}
		return fmt.Sprintf("%06d", n%bound), nil
	}
}
