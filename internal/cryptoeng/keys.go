// Package cryptoeng implements Ciphy's client-side cryptography per
// ADR-0003 (docs/architecture/adr/0003-e2ee.md) and the crypto section of
// docs/architecture/interface-contract.md: X25519 for encryption, Ed25519
// for signing, AES-256-GCM, HKDF-SHA256, and Argon2id password hashing.
// No custom algorithms are introduced; all primitives come from the Go
// standard library and golang.org/x/crypto. Private keys never leave the
// device (see vault.go).
package cryptoeng

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Key sizes, in bytes.
const (
	x25519KeySize   = 32
	ed25519PubSize  = 32
	ed25519PrivSize = 64 // seed (32) || public key (32), Go stdlib form
	ed25519SeedSize = 32
)

// DeviceKeys is one device's identity: an X25519 keypair for E2EE key
// wrapping and an Ed25519 keypair for signing. Private halves are secrets
// and must only be persisted via Vault (mode 0600, see vault.go).
type DeviceKeys struct {
	X25519Private  []byte
	X25519Public   []byte
	Ed25519Private []byte
	Ed25519Public  []byte
}

// GenerateDeviceKeys creates a fresh X25519 + Ed25519 device identity using
// crypto/rand. Returned slices are independent copies.
func GenerateDeviceKeys() (*DeviceKeys, error) {
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("cryptoeng: generate X25519 key: %w", err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("cryptoeng: generate Ed25519 key: %w", err)
	}
	k := &DeviceKeys{
		X25519Private:  append([]byte(nil), xPriv.Bytes()...),
		X25519Public:   append([]byte(nil), xPriv.PublicKey().Bytes()...),
		Ed25519Private: append([]byte(nil), edPriv...),
		Ed25519Public:  append([]byte(nil), edPub...),
	}
	if len(k.X25519Private) != x25519KeySize || len(k.X25519Public) != x25519KeySize ||
		len(k.Ed25519Private) != ed25519PrivSize || len(k.Ed25519Public) != ed25519PubSize {
		return nil, errors.New("cryptoeng: generated key of unexpected size")
	}
	return k, nil
}

// EncodePub returns the standard base64 encoding of a raw public key, the
// form stored in Device.X25519PublicKey / Ed25519PublicKey (64 chars incl.
// padding for a 32-byte key). A nil/empty key encodes to "".
func EncodePub(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return base64.StdEncoding.EncodeToString(b)
}

// DecodePub decodes a base64-encoded 32-byte public key. Standard encoding
// is canonical; raw (unpadded) and URL-safe spellings are also accepted so
// keys copied through URLs/QR codes still parse. Anything that does not
// decode to exactly 32 bytes is rejected.
func DecodePub(s string) ([]byte, error) {
	b, err := decodeBase64(s)
	if err != nil {
		return nil, err
	}
	if len(b) != x25519KeySize {
		return nil, fmt.Errorf("cryptoeng: public key has wrong length %d, want %d", len(b), x25519KeySize)
	}
	return b, nil
}

// EncodePub is the method form of the package-level EncodePub.
func (k *DeviceKeys) EncodePub(b []byte) string { return EncodePub(b) }

// DecodePub is the method form of the package-level DecodePub.
func (k *DeviceKeys) DecodePub(s string) ([]byte, error) { return DecodePub(s) }

// X25519PublicB64 returns the base64 X25519 public key. If only the private
// key is set, the public key is derived from it.
func (k *DeviceKeys) X25519PublicB64() string {
	if k == nil {
		return ""
	}
	if len(k.X25519Public) == x25519KeySize {
		return EncodePub(k.X25519Public)
	}
	pub, err := x25519PublicFromPrivate(k.X25519Private)
	if err != nil {
		return ""
	}
	return EncodePub(pub)
}

// Ed25519PublicB64 returns the base64 Ed25519 public key. If only the
// private key is set, the public key is derived from it.
func (k *DeviceKeys) Ed25519PublicB64() string {
	if k == nil {
		return ""
	}
	if len(k.Ed25519Public) == ed25519PubSize {
		return EncodePub(k.Ed25519Public)
	}
	priv, err := ed25519PrivateKey(k.Ed25519Private)
	if err != nil {
		return ""
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return ""
	}
	return EncodePub(pub)
}

// x25519PublicFromPrivate derives the public key for a 32-byte private key.
func x25519PublicFromPrivate(priv []byte) ([]byte, error) {
	key, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("cryptoeng: invalid X25519 private key: %w", err)
	}
	return key.PublicKey().Bytes(), nil
}

// x25519PrivateKey parses a raw 32-byte X25519 private key.
func x25519PrivateKey(priv []byte) (*ecdh.PrivateKey, error) {
	key, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("cryptoeng: invalid X25519 private key: %w", err)
	}
	return key, nil
}

// ed25519PrivateKey normalizes a 32-byte seed or a 64-byte Go private key
// into an ed25519.PrivateKey, copying the bytes.
func ed25519PrivateKey(priv []byte) (ed25519.PrivateKey, error) {
	switch len(priv) {
	case ed25519SeedSize:
		return ed25519.NewKeyFromSeed(append([]byte(nil), priv...)), nil
	case ed25519PrivSize:
		return ed25519.PrivateKey(append([]byte(nil), priv...)), nil
	default:
		return nil, fmt.Errorf("cryptoeng: invalid Ed25519 private key length %d", len(priv))
	}
}

// SignMessage signs msg with an Ed25519 private key (64-byte Go form, or a
// 32-byte seed) and returns the signature as standard base64. It returns ""
// if the key is malformed rather than panicking — callers must treat an
// empty signature as failure.
func SignMessage(priv []byte, msg []byte) string {
	key, err := ed25519PrivateKey(priv)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, msg))
}

// VerifyMessage reports whether sigB64 is a valid Ed25519 signature of msg
// under the base64 public key pubB64. Malformed encodings or wrong lengths
// verify as false.
func VerifyMessage(pubB64 string, msg []byte, sigB64 string) bool {
	pub, err := DecodePub(pubB64)
	if err != nil {
		return false
	}
	sig, err := decodeBase64(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), msg, sig)
}

// Argon2id parameters for password hashing (RFC 9106 second recommended
// option): time=3, memory=64 MiB, threads=4, 32-byte output, 16-byte salt.
const (
	argon2Time      = 3
	argon2MemoryKiB = 64 * 1024
	argon2Threads   = 4
	argon2KeyLen    = 32
	argon2SaltLen   = 16
	argon2Version   = 19
)

// VerifyPassword bounds: an attacker-supplied encoded hash must not be able
// to force huge memory/CPU allocations during verification (hash-DoS).
const (
	argon2MaxMemoryKiB = 256 * 1024
	argon2MaxTime      = 20
	argon2MaxThreads   = 16
	argon2MinSaltLen   = 8
	argon2MaxSaltLen   = 64
	argon2MinKeyLen    = 16
	argon2MaxKeyLen    = 64
	argon2MaxEncoded   = 1024
)

// HashPassword derives an Argon2id hash of pw with a fresh 16-byte random
// salt and returns it in PHC string format:
//
//	$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>
//
// (salt and hash are raw-stdlib base64 without padding, per the PHC spec.)
func HashPassword(pw string) (string, error) {
	salt := make([]byte, argon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("cryptoeng: read salt: %w", err)
	}
	hash := argon2.IDKey([]byte(pw), salt, argon2Time, argon2MemoryKiB, argon2Threads, argon2KeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2Version, argon2MemoryKiB, argon2Time, argon2Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash)), nil
}

// VerifyPassword reports whether pw matches an encoded Argon2id hash
// produced by HashPassword (or any PHC argon2id string within the cost
// bounds above). The comparison is constant-time; malformed or out-of-bounds
// encodings verify as false.
func VerifyPassword(pw, encoded string) bool {
	params, salt, hash, err := parseArgon2idPHC(encoded)
	if err != nil {
		return false
	}
	if len(hash) == 0 || len(hash) > 1<<16 {
		return false
	}
	computed := argon2.IDKey([]byte(pw), salt, params.time, params.memoryKiB, params.threads, uint32(len(hash))) // #nosec G115 -- hash length bounded directly above
	return subtle.ConstantTimeCompare(computed, hash) == 1
}

type argon2Params struct {
	memoryKiB uint32
	time      uint32
	threads   uint8
}

// parseArgon2idPHC strictly parses "$argon2id$v=19$m=…,t=…,p=…$salt$hash".
func parseArgon2idPHC(encoded string) (argon2Params, []byte, []byte, error) {
	var fail = func(msg string) (argon2Params, []byte, []byte, error) {
		return argon2Params{}, nil, nil, errors.New("cryptoeng: " + msg)
	}
	if len(encoded) > argon2MaxEncoded {
		return fail("encoded hash too long")
	}
	parts := strings.Split(encoded, "$")
	// ["", "argon2id", "v=19", "m=…,t=…,p=…", salt, hash]
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return fail("malformed encoded hash")
	}
	if parts[2] != fmt.Sprintf("v=%d", argon2Version) {
		return fail("unsupported argon2id version")
	}
	var p argon2Params
	seen := map[string]bool{}
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return fail("malformed argon2id parameters")
		}
		n, err := parseDecimal(v)
		if err != nil {
			return fail("malformed argon2id parameters")
		}
		switch k {
		case "m":
			if n < 8 || n > 1<<20 {
				return fail("argon2id memory parameter out of range")
			}
			p.memoryKiB = uint32(n) // #nosec G115 -- range-checked directly above
		case "t":
			if n < 1 || n > 100 {
				return fail("argon2id time parameter out of range")
			}
			p.time = uint32(n) // #nosec G115 -- range-checked directly above
		case "p":
			if n < 1 || n > 255 {
				return fail("argon2id parallelism parameter out of range")
			}
			p.threads = uint8(n) // #nosec G115 -- range-checked directly above
		default:
			return fail("unknown argon2id parameter")
		}
		if seen[k] {
			return fail("duplicate argon2id parameter")
		}
		seen[k] = true
	}
	if len(seen) != 3 || p.memoryKiB == 0 || p.time == 0 || p.threads == 0 {
		return fail("missing argon2id parameters")
	}
	if p.memoryKiB > argon2MaxMemoryKiB || p.time > argon2MaxTime || p.threads > argon2MaxThreads {
		return fail("argon2id parameters out of bounds")
	}
	salt, err := decodeBase64Raw(parts[4])
	if err != nil || len(salt) < argon2MinSaltLen || len(salt) > argon2MaxSaltLen {
		return fail("invalid salt")
	}
	hash, err := decodeBase64Raw(parts[5])
	if err != nil || len(hash) < argon2MinKeyLen || len(hash) > argon2MaxKeyLen {
		return fail("invalid hash")
	}
	return p, salt, hash, nil
}

// parseDecimal parses a non-negative decimal integer (digits only) without
// strconv, rejecting signs, spaces and overflow.
func parseDecimal(s string) (int64, error) {
	if s == "" {
		return 0, errors.New("empty number")
	}
	var n int64
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, errors.New("not a decimal integer")
		}
		n = n*10 + int64(c-'0')
		if n > 1<<31 {
			return 0, errors.New("number too large")
		}
	}
	return n, nil
}

// decodeBase64 decodes standard base64, falling back to raw and URL-safe
// spellings. Surrounding whitespace is trimmed.
func decodeBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("cryptoeng: empty base64 input")
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	}
	var lastErr error
	for _, enc := range encodings {
		b, err := enc.DecodeString(s)
		if err == nil {
			return b, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("cryptoeng: invalid base64: %w", lastErr)
}

// decodeBase64Raw decodes the unpadded stdlib base64 used in PHC strings,
// accepting the padded spelling as a fallback.
func decodeBase64Raw(s string) ([]byte, error) {
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}
