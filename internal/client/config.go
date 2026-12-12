// Package client is Ciphy's synchronous REST/WebSocket client: config
// persistence, the HTTP API surface (auth, users, conversations, messages,
// social graph, webhooks), chunked file transfer, and the offline outbox.
//
// Base URL convention (interface-contract.md): the contract base is /api/v1
// and the WebSocket endpoint is /ws (token via ?token=). Config.ServerURL is
// the server origin (scheme://host[:port], optional trailing slash). A
// ServerURL that already ends in /api/v1 is honoured as-is (the suffix is not
// doubled, and WSURL derives the origin by stripping it), so both forms work.
package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Bvesroy/ciphy/internal/core"
)

// Config is the persisted client configuration (config.json, mode 0600).
//
// Note: the binding contract spells ServerURL/Token/HookToken/Servers with
// JSON tags and leaves Username/UserID/DeviceID untagged. The tags below add
// snake_case keys for those three for consistency with the rest of the file
// (and with core.Device's user_id/device_id); Go's decoder matches keys
// case-insensitively, so a file written with the untagged Go field names
// ("Username") still loads. UserID/DeviceID keys differ ("user_id" vs
// "UserID") — files round-trip through Save/Load, which is the supported path.
type Config struct {
	ServerURL string        `json:"server_url"`
	Token     string        `json:"token,omitempty"`
	Username  string        `json:"username,omitempty"`
	UserID    core.UserID   `json:"user_id,omitempty"`
	DeviceID  core.DeviceID `json:"device_id,omitempty"`
	HookToken string        `json:"hook_token,omitempty"`
	Servers   []string      `json:"servers,omitempty"`
}

// DefaultHomeDir returns the Ciphy home directory: $CIPHY_HOME when set,
// otherwise ~/.ciphy. It returns ".ciphy" as a last resort when the user's
// home directory cannot be determined (os.UserHomeDir error), rather than
// the empty string, so callers always get a usable relative path.
func DefaultHomeDir() string {
	if home := os.Getenv("CIPHY_HOME"); home != "" {
		return home
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".ciphy"
	}
	return filepath.Join(home, ".ciphy")
}

// DefaultConfigPath returns $CIPHY_HOME/config.json or ~/.ciphy/config.json.
func DefaultConfigPath() (string, error) {
	if home := os.Getenv("CIPHY_HOME"); home != "" {
		return filepath.Join(home, "config.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("ciphy: home directory: %w", err)
	}
	return filepath.Join(home, ".ciphy", "config.json"), nil
}

// LoadConfig loads the config at path. An empty path means the default config
// path. A missing file yields an empty (zero) Config and no error — that is
// the first-run state, not a failure; any other read/parse error is returned.
func LoadConfig(path string) (*Config, error) {
	if path == "" {
		p, err := DefaultConfigPath()
		if err != nil {
			return nil, err
		}
		path = p
	}
	data, err := os.ReadFile(path) // #nosec G304 -- user's own local config/cache/download path (operator-specified)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return &Config{}, nil
		}
		return nil, fmt.Errorf("ciphy: load config %s: %w", path, err)
	}
	if len(data) == 0 {
		return &Config{}, nil
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("ciphy: parse config %s: %w", path, err)
	}
	return &cfg, nil
}

// Save persists the config atomically (temp file in the same directory +
// rename) with mode 0600, creating parent directories (0700) as needed. An
// empty path means the default config path.
func (c *Config) Save(path string) error {
	if path == "" {
		p, err := DefaultConfigPath()
		if err != nil {
			return err
		}
		path = p
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("ciphy: encode config: %w", err)
	}
	data = append(data, '\n')
	return writeFileAtomic(path, data, 0o600)
}

// writeFileAtomic writes data to a temp file in the same directory as path,
// chmods it to perm, fsyncs, and renames it over path. Parent directories are
// created with 0700. On any failure the temp file is removed and the previous
// destination (if any) is left untouched.
func writeFileAtomic(path string, data []byte, perm fs.FileMode) error {
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("ciphy: create directory %s: %w", dir, err)
		}
	}
	tmp, err := os.CreateTemp(dir, ".ciphy-tmp-*")
	if err != nil {
		return fmt.Errorf("ciphy: create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		return cleanup(fmt.Errorf("ciphy: chmod temp file: %w", err))
	}
	if _, err := tmp.Write(data); err != nil {
		return cleanup(fmt.Errorf("ciphy: write temp file %s: %w", tmpName, err))
	}
	if err := tmp.Sync(); err != nil {
		return cleanup(fmt.Errorf("ciphy: sync temp file %s: %w", tmpName, err))
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("ciphy: close temp file %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("ciphy: rename temp file to %s: %w", path, err)
	}
	return nil
}
