package cryptoeng

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Vault is a minimal on-disk secret store: one file per name inside Dir,
// named "<sanitized name>.secret", always mode 0600 inside a 0700
// directory. Writes are atomic (temp file in the same directory + rename)
// so a crash never leaves a torn secret. Names are untrusted input — they
// are sanitized to a single safe path component and the resolved path is
// re-verified to stay inside Dir, so "../", absolute paths and separators
// can never escape the vault.
type Vault struct {
	Dir string
}

// NewVault returns a Vault rooted at dir (created on first write).
func NewVault(dir string) *Vault {
	return &Vault{Dir: dir}
}

// sanitizeVaultName maps an arbitrary name to one safe file-name component:
// [A-Za-z0-9._-] are kept, everything else becomes '_', leading/trailing
// dots are stripped. An empty result or an over-long name is an error
// rather than a silent truncation (which could collide two secrets).
func sanitizeVaultName(name string) (string, error) {
	if strings.ContainsRune(name, '\x00') {
		return "", errors.New("cryptoeng: vault name contains NUL")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("cryptoeng: empty vault name")
	}
	var b strings.Builder
	b.Grow(len(name))
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.TrimRight(strings.TrimLeft(b.String(), "."), ".")
	if out == "" {
		return "", errors.New("cryptoeng: vault name sanitizes to empty")
	}
	if len(out) > 128 {
		return "", errors.New("cryptoeng: vault name too long")
	}
	return out, nil
}

// vaultPath resolves name to <Dir>/<sanitized>.secret and verifies, as
// defense in depth, that the result is directly inside Dir.
func (v *Vault) vaultPath(name string) (string, error) {
	if v == nil || v.Dir == "" {
		return "", errors.New("cryptoeng: vault has no directory")
	}
	sanitized, err := sanitizeVaultName(name)
	if err != nil {
		return "", err
	}
	dir := filepath.Clean(v.Dir)
	path := filepath.Join(dir, sanitized+".secret")
	if filepath.Dir(path) != dir {
		return "", errors.New("cryptoeng: vault path escapes vault directory")
	}
	return path, nil
}

func (v *Vault) ensureDir() error {
	if v == nil || v.Dir == "" {
		return errors.New("cryptoeng: vault has no directory")
	}
	if err := os.MkdirAll(v.Dir, 0o700); err != nil {
		return fmt.Errorf("cryptoeng: create vault dir: %w", err)
	}
	return nil
}

// Set stores value under name, creating/replacing <name>.secret with mode
// 0600 via an atomic temp-file+rename in the vault directory.
func (v *Vault) Set(name, value string) error {
	path, err := v.vaultPath(name)
	if err != nil {
		return err
	}
	if err := v.ensureDir(); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(v.Dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("cryptoeng: create vault temp file: %w", err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	// CreateTemp already uses 0600; chmod explicitly so the result does
	// not depend on umask oddities.
	if err := os.Chmod(tmpName, 0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("cryptoeng: chmod vault temp file: %w", err)
	}
	if _, err := io.WriteString(tmp, value); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("cryptoeng: write vault temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("cryptoeng: sync vault temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("cryptoeng: close vault temp file: %w", err)
	}
	if err := renameReplace(tmpName, path); err != nil {
		return fmt.Errorf("cryptoeng: store secret: %w", err)
	}
	committed = true
	// Best effort: durably record the rename itself. Directory sync is
	// unsupported on some platforms (e.g. Windows), hence ignored errors.
	if d, err := os.Open(v.Dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	// Rename carries the temp file's 0600 mode over; chmod again so a
	// pre-existing wider-perm destination can never survive a fallback
	// rename path that preserves it.
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("cryptoeng: chmod secret file: %w", err)
	}
	return nil
}

// renameReplace renames src over dst, falling back to remove+rename on
// platforms (Windows) where rename refuses to replace an existing file.
func renameReplace(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Rename(src, dst)
}

// Get returns the value stored under name. A missing secret returns an
// error wrapping os.ErrNotExist.
func (v *Vault) Get(name string) (string, error) {
	path, err := v.vaultPath(name)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(path) // #nosec G304 -- vault file name sanitized (no separators/dotdot) under the user's vault dir
	if err != nil {
		return "", fmt.Errorf("cryptoeng: read secret %q: %w", name, err)
	}
	return string(data), nil
}

// Delete removes the secret stored under name. Deleting a missing secret
// is a no-op (idempotent).
func (v *Vault) Delete(name string) error {
	path, err := v.vaultPath(name)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cryptoeng: delete secret %q: %w", name, err)
	}
	return nil
}

// keysVaultName is the vault entry holding the device keys.
const keysVaultName = "keys"

// storedKeys is the on-disk JSON form of DeviceKeys (base64 fields).
type storedKeys struct {
	X25519Private  string `json:"x25519_private"`
	X25519Public   string `json:"x25519_public"`
	Ed25519Private string `json:"ed25519_private"`
	Ed25519Public  string `json:"ed25519_public"`
}

// SaveKeys stores k in the vault under "keys" as JSON with base64 fields.
// Private keys must be present and well-formed; any supplied public key
// must match the one derived from the private key, otherwise SaveKeys
// refuses to persist an inconsistent identity.
func (v *Vault) SaveKeys(k *DeviceKeys) error {
	if k == nil {
		return errors.New("cryptoeng: no keys to save")
	}
	xPub, err := x25519PublicFromPrivate(k.X25519Private)
	if err != nil {
		return err
	}
	if len(k.X25519Public) > 0 && !bytes.Equal(k.X25519Public, xPub) {
		return errors.New("cryptoeng: X25519 public key does not match private key")
	}
	edPriv, err := ed25519PrivateKey(k.Ed25519Private)
	if err != nil {
		return err
	}
	edPub, asserted := edPriv.Public().(ed25519.PublicKey)
	if !asserted {
		return errors.New("cryptoeng: Ed25519 private key has unexpected public key type")
	}
	if len(k.Ed25519Public) > 0 && !bytes.Equal(k.Ed25519Public, edPub) {
		return errors.New("cryptoeng: Ed25519 public key does not match private key")
	}
	stored := storedKeys{
		X25519Private:  base64.StdEncoding.EncodeToString(k.X25519Private),
		X25519Public:   base64.StdEncoding.EncodeToString(xPub),
		Ed25519Private: base64.StdEncoding.EncodeToString(edPriv),
		Ed25519Public:  base64.StdEncoding.EncodeToString(edPub),
	}
	data, err := json.Marshal(stored)
	if err != nil {
		return fmt.Errorf("cryptoeng: encode keys: %w", err)
	}
	return v.Set(keysVaultName, string(data))
}

// LoadKeys reads and validates the device keys saved by SaveKeys. Lengths
// are enforced and each public key must match its private key — a tampered
// or truncated vault entry is rejected instead of being trusted.
func (v *Vault) LoadKeys() (*DeviceKeys, error) {
	raw, err := v.Get(keysVaultName)
	if err != nil {
		return nil, err
	}
	var stored storedKeys
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		return nil, fmt.Errorf("cryptoeng: corrupt stored keys: %w", err)
	}
	decode := func(s string, want int, what string) ([]byte, error) {
		b, err := decodeBase64(s)
		if err != nil {
			return nil, fmt.Errorf("cryptoeng: stored %s: %w", what, err)
		}
		if len(b) != want {
			return nil, fmt.Errorf("cryptoeng: stored %s has wrong length %d, want %d", what, len(b), want)
		}
		return b, nil
	}
	xPriv, err := decode(stored.X25519Private, x25519KeySize, "X25519 private key")
	if err != nil {
		return nil, err
	}
	xPub, err := decode(stored.X25519Public, x25519KeySize, "X25519 public key")
	if err != nil {
		return nil, err
	}
	edPub, err := decode(stored.Ed25519Public, ed25519PubSize, "Ed25519 public key")
	if err != nil {
		return nil, err
	}
	edPrivRaw, err := decodeBase64(stored.Ed25519Private)
	if err != nil {
		return nil, fmt.Errorf("cryptoeng: stored Ed25519 private key: %w", err)
	}
	edPriv, err := ed25519PrivateKey(edPrivRaw)
	if err != nil {
		return nil, fmt.Errorf("cryptoeng: stored Ed25519 private key: %w", err)
	}
	derivedXPub, err := ecdh.X25519().NewPrivateKey(xPriv)
	if err != nil {
		return nil, fmt.Errorf("cryptoeng: stored X25519 private key: %w", err)
	}
	if !bytes.Equal(derivedXPub.PublicKey().Bytes(), xPub) {
		return nil, errors.New("cryptoeng: stored X25519 public key does not match private key")
	}
	derivedEdPub, asserted := edPriv.Public().(ed25519.PublicKey)
	if !asserted || !bytes.Equal(derivedEdPub, edPub) {
		return nil, errors.New("cryptoeng: stored Ed25519 public key does not match private key")
	}
	return &DeviceKeys{
		X25519Private:  xPriv,
		X25519Public:   xPub,
		Ed25519Private: append([]byte(nil), edPriv...),
		Ed25519Public:  edPub,
	}, nil
}
