package cli

// Everyday commands: auth, status/doctor, messaging, history, search,
// saved/bookmarks, presence, contacts, message actions, version/update/
// uninstall/dev.
//
// INTEGRATION (adapter helpers): every call whose exact signature was not
// locked in the task spec is wrapped in the small helpers at the top of
// this file (authRegisterCall, createConversationCall, addMemberCall,
// createInviteCall, editMessageCall, reportCall, createWebhookCall). If a
// parallel package's signature differs, patch only those helpers.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Bvesroy/ciphy/internal/client"
	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/Bvesroy/ciphy/internal/cryptoeng"
)

// ---------------------------------------------------------------------------
// Client adapter helpers (assumed signatures — patch here if they differ)
// ---------------------------------------------------------------------------

func authRegisterFullCall(ctx context.Context, c *client.Client, username, displayName, password, deviceName, xPub, ePub string, noPassword bool, connectSalt, connectVerifier string) (*client.AuthResult, error) {
	return c.RegisterWithOptions(ctx, username, displayName, password, deviceName, xPub, ePub, noPassword, connectSalt, connectVerifier)
}

func authLoginCall(ctx context.Context, c *client.Client, username, password, deviceName, xPub, ePub string) (*client.AuthResult, error) {
	return c.Login(ctx, username, password, deviceName, xPub, ePub)
}

func createConversationCall(ctx context.Context, c *client.Client, conv core.Conversation) (*core.Conversation, error) {
	ids := make([]core.UserID, 0, len(conv.Members))
	for _, m := range conv.Members {
		ids = append(ids, m.UserID)
	}
	return c.CreateConversation(ctx, conv.Kind, conv.Name, ids, conv.E2EE, conv.Public)
}

func addMemberCall(ctx context.Context, c *client.Client, convID core.ConversationID, userID core.UserID, role string) error {
	return c.AddMember(ctx, convID, userID, role)
}

func createInviteCall(ctx context.Context, c *client.Client, convID core.ConversationID, maxUses, expiresInHours int) (*core.Invite, error) {
	return c.CreateInvite(ctx, convID, maxUses, expiresInHours)
}

func editMessageCall(ctx context.Context, c *client.Client, id core.MessageID, body string) error {
	return c.EditMessage(ctx, id, body)
}

func reportCall(ctx context.Context, c *client.Client, targetType, targetID, reason string) error {
	return c.Report(ctx, targetType, targetID, reason)
}

func createWebhookCall(ctx context.Context, c *client.Client, w core.Webhook) (*core.Webhook, error) {
	return c.CreateWebhook(ctx, w.URL, w.Events, w.Secret)
}

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

func applyAuthResult(a *app, res *client.AuthResult) error {
	a.cfg.Token = res.Token
	a.cfg.Username = res.User.Username
	a.cfg.UserID = res.User.ID
	a.cfg.DeviceID = res.Device.ID
	ensureServerListed(a.cfg)
	return saveConfig(a.cfg)
}

func ensureServerListed(cfg *client.Config) {
	if cfg.ServerURL == "" {
		return
	}
	for _, s := range cfg.Servers {
		if s == cfg.ServerURL {
			return
		}
	}
	cfg.Servers = append(cfg.Servers, cfg.ServerURL)
}

func newRegisterCmd() *cobra.Command {
	var password, display, deviceName, connectCode string
	var noPassword bool
	cmd := &cobra.Command{
		Use:   "register <username>",
		Short: "Create an account on the configured server",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(false)
			if err != nil {
				return err
			}
			pw := ""
			if noPassword {
				if password != "" {
					return fmt.Errorf("--no-password cannot be combined with --password")
				}
			} else {
				p, err := readPasswordConfirmed(cmd, password)
				if err != nil {
					return err
				}
				pw = p
				if pw == "" {
					return fmt.Errorf("empty password")
				}
			}
			if connectCode == "" && isTTY(cmd) {
				prompted, perr := readPasswordPrompt(cmd, "", "Connect password (blank = discoverable by everyone): ")
				if perr != nil {
					return perr
				}
				if prompted != "" {
					conf, cerr := readPasswordPrompt(cmd, "", "Confirm connect password: ")
					if cerr != nil {
						return cerr
					}
					if prompted != conf {
						return fmt.Errorf("connect passwords did not match")
					}
					connectCode = prompted
				}
			}
			connectSalt, connectVerifier := "", ""
			if connectCode != "" {
				salt, serr := cryptoeng.NewRoomSalt()
				if serr != nil {
					return serr
				}
				verifier, verr := cryptoeng.RoomCodeVerifier(connectCode, salt)
				if verr != nil {
					return verr
				}
				connectSalt, connectVerifier = salt, verifier
			}
			username := core.NormalizeUsername(args[0])
			if display == "" {
				display = args[0]
			}
			if deviceName == "" {
				deviceName = defaultDeviceName()
			}
			keys, err := a.loadKeys(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			res, err := authRegisterFullCall(ctx, a.cl, username, display, pw, deviceName, keys.X25519PublicB64(), keys.Ed25519PublicB64(), noPassword, connectSalt, connectVerifier)
			if err != nil {
				return fmt.Errorf("register: %w", err)
			}
			if err := applyAuthResult(a, res); err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Registered and logged in as @%s on %s (device %s).\n", a.cfg.Username, a.cfg.ServerURL, a.cfg.DeviceID)
			return nil
		},
	}
	cmd.Flags().StringVar(&password, "password", "", "password (prefer interactive prompt or CIPHY_PASSWORD env)")
	cmd.Flags().BoolVar(&noPassword, "no-password", false, "create a PUBLIC account with no password (the device token saved here is the only credential; losing this config loses the account)")
	cmd.Flags().StringVar(&connectCode, "connect-code", "", "optional connect password: only people who enter this code can find/chat with you")
	cmd.Flags().StringVar(&display, "display-name", "", "display name (default: username as typed)")
	cmd.Flags().StringVar(&deviceName, "device-name", "", "device name registered with the server")
	return cmd
}

func newLoginCmd() *cobra.Command {
	var password, deviceName string
	cmd := &cobra.Command{
		Use:   "login <username>",
		Short: "Log in to the configured server",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(false)
			if err != nil {
				return err
			}
			pw, err := readPassword(cmd, password)
			if err != nil {
				return err
			}
			if pw == "" {
				return fmt.Errorf("empty password")
			}
			if deviceName == "" {
				deviceName = defaultDeviceName()
			}
			keys, err := a.loadKeys(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			res, err := authLoginCall(ctx, a.cl, core.NormalizeUsername(args[0]), pw, deviceName, keys.X25519PublicB64(), keys.Ed25519PublicB64())
			if err != nil {
				return fmt.Errorf("login: %w", err)
			}
			if err := applyAuthResult(a, res); err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Logged in as @%s on %s (device %s).\n", a.cfg.Username, a.cfg.ServerURL, a.cfg.DeviceID)
			return nil
		},
	}
	cmd.Flags().StringVar(&password, "password", "", "password (prefer interactive prompt or CIPHY_PASSWORD env)")
	cmd.Flags().StringVar(&deviceName, "device-name", "", "device name registered with the server")
	return cmd
}

func newLogoutCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Log out (revokes this device's token server-side; local keys are kept)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(false)
			if err != nil {
				return err
			}
			if a.cfg.Token != "" {
				ctx, cancel := ctxTimeout(15 * time.Second)
				if err := a.cl.Logout(ctx); err != nil {
					fmt.Fprintf(outW(cmd), "Warning: server logout failed: %v\n", err)
				}
				cancel()
			}
			a.cfg.Token = ""
			a.cfg.HookToken = ""
			if err := saveConfig(a.cfg); err != nil {
				return err
			}
			fmt.Fprintln(outW(cmd), "Logged out (local device keys kept in the vault).")
			return nil
		},
	}
}

func newWhoamiCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "whoami",
		Short: "Show the current account (from GET /me)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(20 * time.Second)
			defer cancel()
			me, err := a.cl.Me(ctx)
			if err != nil {
				return fmt.Errorf("whoami: %w", err)
			}
			a.cfg.Username = me.User.Username
			a.cfg.UserID = me.User.ID
			if me.HookToken != "" {
				a.cfg.HookToken = me.HookToken
			}
			_ = saveConfig(a.cfg)
			out := outW(cmd)
			fmt.Fprintf(out, "@%s  %s\n", me.User.Username, me.User.DisplayName)
			fmt.Fprintf(out, "user_id:  %s\ndevice:   %s\nserver:   %s\nhook:     %s\n",
				me.User.ID, a.cfg.DeviceID, a.cfg.ServerURL, boolWord(me.HookToken != ""))
			return nil
		},
	}
}

func boolWord(b bool) string {
	if b {
		return "configured"
	}
	return "not configured"
}

// ---------------------------------------------------------------------------
// status / doctor / version
// ---------------------------------------------------------------------------

func newStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Quick status: account, server health, outbox, version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(false)
			if err != nil {
				return err
			}
			out := outW(cmd)
			fmt.Fprintf(out, "ciphy %s (commit %s)\n", Version, Commit)
			fmt.Fprintf(out, "home:    %s\nconfig:  %s\nserver:  %s\n", a.home, a.cfgPath, a.cfg.ServerURL)
			if a.cfg.Token == "" {
				fmt.Fprintln(out, "account: not logged in (run: ciphy register/login <username>)")
			} else {
				fmt.Fprintf(out, "account: @%s (user %s, device %s)\n", a.cfg.Username, a.cfg.UserID, a.cfg.DeviceID)
			}
			if pref, ok := a.vaultGet("preferred_transport"); ok {
				fmt.Fprintf(out, "transport preference: %s\n", pref)
			}
			fmt.Fprintf(out, "outbox:  %d queued message(s)\n", pendingOutboxCount(a.home))
			ctx, cancel := ctxTimeout(10 * time.Second)
			defer cancel()
			if err := a.cl.Health(ctx); err != nil {
				fmt.Fprintf(out, "health:  UNREACHABLE (%v)\n", err)
			} else {
				fmt.Fprintln(out, "health:  ok")
			}
			return nil
		},
	}
}

type doctorCheck struct {
	name string
	ok   bool
	warn bool
	msg  string
}

func newDoctorCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Check config, keys, server health, transports and disk (read-only)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(false)
			if err != nil {
				return err
			}
			out := outW(cmd)
			var checks []doctorCheck
			// Config
			if _, serr := os.Stat(a.cfgPath); serr == nil {
				checks = append(checks, doctorCheck{"config file", true, false, a.cfgPath})
			} else {
				checks = append(checks, doctorCheck{"config file", false, true, "missing (" + a.cfgPath + ") — run ciphy register/login"})
			}
			// Keys
			if _, kerr := a.loadKeys(false); kerr == nil {
				checks = append(checks, doctorCheck{"device keys", true, false, "present in vault"})
			} else {
				checks = append(checks, doctorCheck{"device keys", false, true, "missing — generated automatically on login/register"})
			}
			// Server health
			ctx, cancel := ctxTimeout(10 * time.Second)
			herr := a.cl.Health(ctx)
			cancel()
			if herr == nil {
				checks = append(checks, doctorCheck{"server health", true, false, a.cfg.ServerURL})
			} else {
				checks = append(checks, doctorCheck{"server health", false, false, fmt.Sprintf("%s unreachable: %v", a.cfg.ServerURL, herr)})
			}
			// SSH binary (ssh transport needs it)
			if p, lerr := exec.LookPath("ssh"); lerr == nil {
				checks = append(checks, doctorCheck{"ssh binary", true, false, p})
			} else {
				checks = append(checks, doctorCheck{"ssh binary", false, true, "not on PATH — ssh transport will be unavailable"})
			}
			// Tor proxy probe (127.0.0.1:9050 default)
			if conn, derr := net.DialTimeout("tcp", "127.0.0.1:9050", 700*time.Millisecond); derr == nil {
				_ = conn.Close()
				checks = append(checks, doctorCheck{"tor proxy 127.0.0.1:9050", true, false, "accepting connections"})
			} else {
				checks = append(checks, doctorCheck{"tor proxy 127.0.0.1:9050", false, true, "not reachable — tor transport will be unavailable unless configured elsewhere"})
			}
			// Disk / home writable
			probe := filepath.Join(a.home, ".doctor-write-check")
			if werr := os.WriteFile(probe, []byte("ok"), 0o600); werr == nil {
				_ = os.Remove(probe)
				checks = append(checks, doctorCheck{"config dir writable", true, false, a.home})
			} else {
				checks = append(checks, doctorCheck{"config dir writable", false, false, werr.Error()})
			}
			// Outbox
			if n := pendingOutboxCount(a.home); n > 0 {
				checks = append(checks, doctorCheck{"outbox", false, true, fmt.Sprintf("%d queued message(s) awaiting delivery", n)})
			} else {
				checks = append(checks, doctorCheck{"outbox", true, false, "empty"})
			}
			fails := 0
			for _, c := range checks {
				mark := "PASS"
				if !c.ok && c.warn {
					mark = "WARN"
				} else if !c.ok {
					mark = "FAIL"
					fails++
				}
				fmt.Fprintf(out, "[%-4s] %-24s %s\n", mark, c.name, c.msg)
			}
			fmt.Fprintf(out, "doctor: %d failure(s)\n", fails)
			return nil
		},
	}
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := outW(cmd)
			fmt.Fprintf(out, "ciphy %s\ncommit: %s\nbuilt:  %s\ngo:     %s/%s\n",
				Version, Commit, firstNonEmpty(BuildDate, "-"), runtime.GOOS, runtime.GOARCH)
			return nil
		},
	}
}

func firstNonEmpty(v, fallback string) string {
	if v != "" {
		return v
	}
	return fallback
}

// ---------------------------------------------------------------------------
// update / uninstall / dev
// ---------------------------------------------------------------------------

type ghRelease struct {
	TagName string `json:"tag_name"`
	HTMLURL string `json:"html_url"`
	Assets  []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

func fetchLatestRelease(ctx context.Context) (*ghRelease, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/Bvesroy/ciphy/releases/latest", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "ciphy-cli/"+Version)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github api: %s", resp.Status)
	}
	var rel ghRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, err
	}
	return &rel, nil
}

func compareVersions(a, b string) int {
	parse := func(s string) []int {
		s = strings.TrimPrefix(strings.TrimSpace(s), "v")
		if i := strings.IndexAny(s, "-+"); i >= 0 {
			s = s[:i]
		}
		parts := strings.Split(s, ".")
		nums := make([]int, len(parts))
		for i, p := range parts {
			n, _ := strconv.Atoi(p)
			nums[i] = n
		}
		return nums
	}
	pa, pb := parse(a), parse(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func newUpdateCmd() *cobra.Command {
	var download bool
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Check GitHub (Bvesroy/ciphy) for a newer release; --download installs it after SHA-256 verification",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := outW(cmd)
			ctx, cancel := ctxTimeout(60 * time.Second)
			defer cancel()
			rel, err := fetchLatestRelease(ctx)
			if err != nil {
				return fmt.Errorf("check for updates: %w", err)
			}
			fmt.Fprintf(out, "latest release: %s (%s)\ncurrent build:  %s\n", rel.TagName, rel.HTMLURL, Version)
			if Version != "dev" && compareVersions(rel.TagName, Version) <= 0 {
				fmt.Fprintln(out, "You are up to date.")
				return nil
			}
			// Pick an asset for this platform.
			var binAsset, sumAsset string
			for _, asset := range rel.Assets {
				l := strings.ToLower(asset.Name)
				if strings.Contains(l, "checksum") || strings.Contains(l, "sha256") || strings.Contains(l, ".sha256") {
					sumAsset = asset.BrowserDownloadURL
					continue
				}
				if strings.Contains(l, runtime.GOOS) && (strings.Contains(l, runtime.GOARCH) ||
					(runtime.GOARCH == "arm64" && strings.Contains(l, "aarch64"))) {
					if binAsset == "" {
						binAsset = asset.BrowserDownloadURL
					}
				}
			}
			if binAsset == "" && len(rel.Assets) > 0 {
				var names []string
				for _, as := range rel.Assets {
					names = append(names, as.Name)
				}
				fmt.Fprintf(out, "No prebuilt binary asset for %s/%s. Assets: %s\nDownload manually: %s\n",
					runtime.GOOS, runtime.GOARCH, strings.Join(names, ", "), rel.HTMLURL)
				return nil
			}
			fmt.Fprintf(out, "A newer version is available. Download: %s\n", binAsset)
			if !download {
				fmt.Fprintln(out, "Run: ciphy update --download   (verifies SHA-256 against the release checksums file before installing)")
				return nil
			}
			if sumAsset == "" {
				return fmt.Errorf("release has no checksums asset — refusing to install an unverified binary")
			}
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil {
				exe = resolved
			}
			tmpBin, err := downloadToTemp(ctx, binAsset, "ciphy-update-*")
			if err != nil {
				return fmt.Errorf("download binary: %w", err)
			}
			defer func() { _ = os.Remove(tmpBin) }()
			sumsRaw, err := downloadBytes(ctx, sumAsset)
			if err != nil {
				return fmt.Errorf("download checksums: %w", err)
			}
			want, ok := parseChecksumFor(sumsRaw, filepath.Base(binAsset))
			if !ok {
				// Fall back: any single-entry checksum file, or match by basename stem.
				want, ok = parseChecksumFuzzy(sumsRaw, binAsset)
			}
			if !ok || want == "" {
				return fmt.Errorf("no checksum entry for %s in checksums file — refusing to install", filepath.Base(binAsset))
			}
			got, err := fileSHA256(tmpBin)
			if err != nil {
				return err
			}
			if !strings.EqualFold(got, want) {
				return fmt.Errorf("SHA-256 mismatch: got %s want %s — refusing to install", got, want)
			}
			fmt.Fprintf(out, "SHA-256 verified (%s…). Installing to %s\n", got[:12], exe)
			if !filepath.IsAbs(exe) {
				return fmt.Errorf("refusing to replace non-absolute executable path %q", exe)
			}
			staged := exe + ".new"           // #nosec G703 -- exe is os.Executable() (local install path), checksum verified above before staging
			data, err := os.ReadFile(tmpBin) // #nosec G304 -- operator/local-configured path, not remote input
			if err != nil {
				return err
			}
			if err := os.WriteFile(staged, data, 0o600); err != nil { // #nosec G703 -- exe is os.Executable() local install path, IsAbs-validated; contents SHA-256-verified before staging
				return fmt.Errorf("stage new binary: %w", err)
			}
			if err := os.Chmod(staged, 0o755); err != nil { // #nosec G302 -- installed binary must be executable; contents already SHA-256 verified
				_ = os.Remove(staged)
				return fmt.Errorf("chmod staged binary: %w", err)
			}
			if err := os.Rename(staged, exe); err != nil {
				_ = os.Remove(staged)
				return fmt.Errorf("replace binary (on Windows, replace ciphy.exe manually from %s): %w", binAsset, err)
			}
			fmt.Fprintln(out, "Updated. Restart ciphy to use the new version.")
			return nil
		},
	}
	cmd.Flags().BoolVar(&download, "download", false, "download, verify SHA-256, and install the newer release")
	return cmd
}

func downloadToTemp(ctx context.Context, url, pattern string) (string, error) {
	resp, err := httpGet(ctx, url)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	tmpDir, terr := ciphyTempDir()
	if terr != nil {
		return "", terr
	}
	f, err := os.CreateTemp(tmpDir, pattern)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	if _, err := io.Copy(f, resp.Body); err != nil {
		return "", err
	}
	return f.Name(), nil
}

func downloadBytes(ctx context.Context, url string) (string, error) {
	resp, err := httpGet(ctx, url)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return string(b), err
}

func httpGet(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ciphy-cli/"+Version)
	resp, err := (&http.Client{Timeout: 120 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return resp, nil
}

func parseChecksumFor(sums, filename string) (string, bool) {
	for _, line := range strings.Split(sums, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == filename {
			return fields[0], true
		}
		if len(fields) >= 2 && strings.TrimPrefix(fields[1], "*") == filename {
			return fields[0], true
		}
	}
	return "", false
}

func parseChecksumFuzzy(sums, url string) (string, bool) {
	base := filepath.Base(url)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	for _, line := range strings.Split(sums, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.Contains(fields[1], stem) {
			return fields[0], true
		}
	}
	// Single-entry checksums file.
	var entries []string
	for _, line := range strings.Split(strings.TrimSpace(sums), "\n") {
		if f := strings.Fields(line); len(f) >= 1 {
			entries = append(entries, f[0])
		}
	}
	if len(entries) == 1 {
		return entries[0], true
	}
	return "", false
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- operator/local-configured path, not remote input
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func newUninstallCmd() *cobra.Command {
	var yes, purgeConfig bool
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Remove this ciphy binary (and optionally the config/key directory)",
		Long: `uninstall removes the running ciphy executable (--yes to confirm).
It then asks whether to also remove the config directory (~/.ciphy, which
contains your device keys and config). Use --purge-config to remove it
without prompting. Server-side account/devices are NOT deleted.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := outW(cmd)
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil {
				exe = resolved
			}
			if !yes && !confirmYes(cmd, fmt.Sprintf("Remove binary %s?", exe)) {
				fmt.Fprintln(out, "Aborted.")
				return nil
			}
			if err := os.Remove(exe); err != nil {
				return fmt.Errorf("remove binary %s: %w", exe, err)
			}
			fmt.Fprintf(out, "Removed %s.\n", exe)
			home := homeDirPath()
			if purgeConfig || confirmYes(cmd, fmt.Sprintf("Also remove config dir %s (keys + config)?", home)) {
				if err := os.RemoveAll(home); err != nil {
					return fmt.Errorf("remove config dir: %w", err)
				}
				fmt.Fprintf(out, "Removed %s.\n", home)
			} else {
				fmt.Fprintf(out, "Kept config dir %s.\n", home)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "confirm binary removal without prompting")
	cmd.Flags().BoolVar(&purgeConfig, "purge-config", false, "also remove the config/key directory without prompting")
	return cmd
}

func newDevCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "dev", Short: "Developer helpers"}
	cmd.AddCommand(&cobra.Command{
		Use:   "setup",
		Short: "Install a sample pre-commit gofmt hook into .git/hooks (never overwrites an existing hook)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := outW(cmd)
			cwd, _ := os.Getwd()
			gitDir := ""
			for d := cwd; ; d = filepath.Dir(d) {
				candidate := filepath.Join(d, ".git")
				if st, err := os.Stat(candidate); err == nil && st.IsDir() {
					gitDir = candidate
					break
				}
				if filepath.Dir(d) == d {
					break
				}
			}
			if gitDir == "" {
				fmt.Fprintln(out, "No .git directory found upward from here — nothing to install.")
				fmt.Fprintln(out, "Tip: run `gofmt -l .` before committing, or `make verify`.")
				return nil
			}
			hook := filepath.Join(gitDir, "hooks", "pre-commit")
			if _, err := os.Stat(hook); err == nil {
				fmt.Fprintf(out, "Hook already exists, left untouched: %s\n", hook)
			} else {
				content := "#!/bin/sh\n# ciphy: gofmt gate (installed by `ciphy dev setup`)\n" +
					"unformatted=$(gofmt -l . 2>/dev/null | grep '\\.go$' || true)\n" +
					"if [ -n \"$unformatted\" ]; then echo \"gofmt needed:\"; echo \"$unformatted\"; exit 1; fi\n"
				if err := os.WriteFile(hook, []byte(content), 0o600); err != nil {
					return err
				}
				if err := os.Chmod(hook, 0o755); err != nil { // #nosec G302 -- git hooks must be executable
					return err
				}
				fmt.Fprintf(out, "Installed gofmt pre-commit hook: %s\n", hook)
			}
			fmt.Fprintln(out, "Hints: gofmt -w <files> · make verify · ciphy quality --quick")
			return nil
		},
	})
	return cmd
}

// ---------------------------------------------------------------------------
// msg / send / chat
// ---------------------------------------------------------------------------

func parseSchedule(s string) (*time.Time, error) {
	if s == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil, fmt.Errorf("--schedule must be RFC3339 (e.g. 2026-12-13T09:00:00Z): %w", err)
	}
	return &t, nil
}

func addSendFlags(cmd *cobra.Command, file *string, encrypt *bool, reply *string, sched *string, forward *string, e2ee *bool, expireHours *int) {
	cmd.Flags().StringVar(file, "file", "", "attach a local file (upload, then send)")
	cmd.Flags().BoolVar(encrypt, "encrypt-file", false, "encrypt the attached file with a fresh file key (E2EE conversations only in v1 — key travels in the message envelope)")
	cmd.Flags().StringVar(reply, "reply-to", "", "message ID to reply to")
	cmd.Flags().StringVar(sched, "schedule", "", "schedule for later (RFC3339)")
	cmd.Flags().StringVar(forward, "forward", "", "message ID to forward (sets forwarded_from)")
	cmd.Flags().IntVar(expireHours, "expire-hours", 0, "attached file expires after N hours (0 = no expiry)")
	cmd.Flags().BoolVar(e2ee, "e2ee", false, "for @user targets: use/create an E2EE DM (each send creates a fresh E2EE thread if none is resolved by @user)")
}

func msgSendFlagsRun(cmd *cobra.Command, a *app, target, text, file string, encrypt bool, reply, sched, forward string, e2ee bool, expireHours int) error {
	t, err := parseSchedule(sched)
	if err != nil {
		return err
	}
	ctx, cancel := ctxTimeout(10 * time.Minute)
	defer cancel()
	msg, err := deliverText(ctx, cmd, a, target, text, sendOpts{
		FilePath: file, EncryptFile: encrypt, ReplyTo: reply, ScheduledFor: t, ForwardedFrom: forward, E2EEDM: e2ee, ExpireHours: expireHours,
	})
	if err != nil {
		return err
	}
	if msg != nil {
		fmt.Fprintf(outW(cmd), "Sent %s (seq %d) to conversation %s.\n", msg.ID, msg.Seq, msg.ConversationID)
	}
	return nil
}

func newMsgCmd() *cobra.Command {
	var file, reply, sched, forward string
	var encrypt bool
	var e2ee bool
	var expireHours int
	cmd := &cobra.Command{
		Use:   "msg @user \"text\"",
		Short: "Send a message to a user (@name), a conversation index, or a conversation ID",
		Long: `Send a text message. The target may be @username (opens/uses the DM),
a conversation index from "ciphy conversations", or a conversation ID.

With --file PATH the file is uploaded and attached. With --encrypt-file the
file is encrypted client-side with a fresh file key; in v1 the file key
travels inside the E2EE message envelope, so this requires an E2EE
conversation (file-key wrapping for plaintext conversations is not yet
supported — the command refuses rather than silently sending plaintext).

If the server is unreachable, the message is queued in the local outbox
and retried on later runs.`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(20 * time.Second)
			_ = flushOutbox(ctx, a)
			cancel()
			text := strings.Join(args[1:], " ")
			return msgSendFlagsRun(cmd, a, args[0], text, file, encrypt, reply, sched, forward, e2ee, expireHours)
		},
	}
	addSendFlags(cmd, &file, &encrypt, &reply, &sched, &forward, &e2ee, &expireHours)
	return cmd
}

func newSendCmd() *cobra.Command {
	var file string
	var encrypt bool
	var reply, sched, forward string
	var e2ee bool
	var expireHours int
	cmd := &cobra.Command{
		Use:   "send @user <text|file>",
		Short: "Send text, or a file if the argument is an existing local path",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			target := args[0]
			rest := args[1:]
			if file == "" && len(rest) == 1 {
				if st, err := os.Stat(rest[0]); err == nil && !st.IsDir() {
					file = rest[0]
					rest = nil
				}
			}
			return msgSendFlagsRun(cmd, a, target, strings.Join(rest, " "), file, encrypt, reply, sched, forward, e2ee, expireHours)
		},
	}
	addSendFlags(cmd, &file, &encrypt, &reply, &sched, &forward, &e2ee, &expireHours)
	return cmd
}

func newChatCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "chat @user|conversation",
		Short: "Open a conversation in the TUI (or line mode when not on a TTY)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(60 * time.Second)
			defer cancel()
			_ = flushOutbox(ctx, a)
			conv, err := resolveConv(ctx, a, args[0])
			if err != nil {
				return err
			}
			if TUIRunnerFunc != nil && os.Getenv("CIPHY_NO_TUI") == "" && isTTY(cmd) {
				return TUIRunnerFunc(ctx, a.cl, a.cfg, a.vaultOpen(), string(conv.ID))
			}
			return lineChat(ctx, cmd, a, conv)
		},
	}
}

// ---------------------------------------------------------------------------
// conversations / history / search / saved / bookmarks
// ---------------------------------------------------------------------------

func newConversationsCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "conversations",
		Aliases: []string{"ls"},
		Short:   "List conversations (numbered — the number opens them elsewhere)",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			convs, err := a.cl.ListConversations(ctx)
			if err != nil {
				return err
			}
			out := outW(cmd)
			if len(convs) == 0 {
				fmt.Fprintln(out, "No conversations yet. Try: ciphy msg @username \"hello\"")
				return nil
			}
			for i := range convs {
				c := convs[i]
				unread := ""
				if seq, rerr := a.cl.GetReadSeq(ctx, c.ID); rerr == nil {
					if latest, lerr := a.cl.ListMessages(ctx, c.ID, 0, 1); lerr == nil && len(latest) > 0 {
						var maxSeq int64
						for _, m := range latest {
							if m.Seq > maxSeq {
								maxSeq = m.Seq
							}
						}
						if maxSeq > seq {
							unread = fmt.Sprintf(" •%d new", maxSeq-seq)
						}
					}
				}
				fmt.Fprintf(out, "%2d. %-30s kind=%-8s%s%s%s id=%s\n", i+1, convLabel(&c, a.cfg.UserID), c.Kind,
					boolMark(c.E2EE, " e2ee"), boolMark(c.Public, " public"), unread, c.ID)
			}
			return nil
		},
	}
}

func newHistoryCmd() *cobra.Command {
	var limit int
	cmd := &cobra.Command{
		Use:   "history <conversation>",
		Short: "Show recent messages in a conversation (index, @user, or ID)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			conv, err := resolveConv(ctx, a, args[0])
			if err != nil {
				return err
			}
			return printHistory(ctx, cmd, a, conv.ID, limit)
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 50, "maximum messages to show")
	return cmd
}

func newSearchCmd() *cobra.Command {
	var limit int
	cmd := &cobra.Command{
		Use:   "search <query>",
		Short: "Search messages (server-side for plaintext; E2EE messages decrypt locally when a wrapped key is present)",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			msgs, err := a.cl.SearchMessages(ctx, strings.Join(args, " "))
			if err != nil {
				return err
			}
			if limit > 0 && len(msgs) > limit {
				msgs = msgs[:limit]
			}
			out := outW(cmd)
			for _, m := range msgs {
				fmt.Fprintf(out, "[%s] %s %s: %s\n", m.ConversationID, fmtTime(m.CreatedAt), m.SenderID, a.displayBody(&m))
			}
			if len(msgs) == 0 {
				fmt.Fprintln(out, "(no matches)")
			}
			return nil
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 50, "maximum results to print")
	return cmd
}

func msgListCmd(use, short string, list func(context.Context, *client.Client) ([]core.Message, error)) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			msgs, err := list(ctx, a.cl)
			if err != nil {
				return err
			}
			printMessages(cmd, a, msgs)
			return nil
		},
	}
}

func newSavedCmd() *cobra.Command {
	return msgListCmd("saved", "List saved messages", func(ctx context.Context, c *client.Client) ([]core.Message, error) {
		return c.ListSaved(ctx)
	})
}

func newBookmarksCmd() *cobra.Command {
	return msgListCmd("bookmarks", "List bookmarked messages", func(ctx context.Context, c *client.Client) ([]core.Message, error) {
		return c.ListBookmarks(ctx)
	})
}

func msgActionCmd(use, short string, fn func(context.Context, *client.Client, core.MessageID) error) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(20 * time.Second)
			defer cancel()
			if err := fn(ctx, a.cl, core.MessageID(args[0])); err != nil {
				return err
			}
			fmt.Fprintf(outW(cmd), "Done: %s %s\n", use, args[0])
			return nil
		},
	}
}

func newSaveCmd() *cobra.Command {
	return msgActionCmd("save <message-id>", "Save a message", func(ctx context.Context, c *client.Client, id core.MessageID) error {
		return c.SaveMessage(ctx, id)
	})
}
func newUnsaveCmd() *cobra.Command {
	return msgActionCmd("unsave <message-id>", "Remove a message from saved", func(ctx context.Context, c *client.Client, id core.MessageID) error {
		return c.UnsaveMessage(ctx, id)
	})
}
func newBookmarkCmd() *cobra.Command {
	return msgActionCmd("bookmark <message-id>", "Bookmark a message", func(ctx context.Context, c *client.Client, id core.MessageID) error {
		return c.BookmarkMessage(ctx, id)
	})
}
func newUnbookmarkCmd() *cobra.Command {
	return msgActionCmd("unbookmark <message-id>", "Remove a bookmark", func(ctx context.Context, c *client.Client, id core.MessageID) error {
		return c.UnbookmarkMessage(ctx, id)
	})
}

// ---------------------------------------------------------------------------
// Message actions: edit/delete/pin/react/read
// ---------------------------------------------------------------------------

func newEditCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "edit <message-id> <new-text>",
		Short: "Edit one of your own messages",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(20 * time.Second)
			defer cancel()
			return editMessageCall(ctx, a.cl, core.MessageID(args[0]), strings.Join(args[1:], " "))
		},
	}
}

func newDeleteMsgCmd() *cobra.Command {
	return msgActionCmd("delete <message-id>", "Delete a message (soft-delete; sender or moderator+)", func(ctx context.Context, c *client.Client, id core.MessageID) error {
		return c.DeleteMessage(ctx, id)
	})
}

func newPinCmd() *cobra.Command {
	var unpin bool
	cmd := &cobra.Command{
		Use:   "pin <message-id>",
		Short: "Pin a message (--unpin to unpin)",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(20 * time.Second)
			defer cancel()
			return a.cl.PinMessage(ctx, core.MessageID(args[0]), !unpin)
		},
	}
	cmd.Flags().BoolVar(&unpin, "unpin", false, "unpin instead of pinning")
	return cmd
}

func newReactCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "react <message-id> <emoji>",
		Short: "React to a message",
		Args:  cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(20 * time.Second)
			defer cancel()
			return a.cl.React(ctx, core.MessageID(args[0]), args[1])
		},
	}
}

func newUnreactCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "unreact <message-id> <emoji>",
		Short: "Remove your reaction from a message",
		Args:  cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(20 * time.Second)
			defer cancel()
			return a.cl.Unreact(ctx, core.MessageID(args[0]), args[1])
		},
	}
}

func newReadCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "read <conversation> [seq]",
		Short: "Mark a conversation read (up to seq, default: latest)",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			ctx, cancel := ctxTimeout(30 * time.Second)
			defer cancel()
			conv, err := resolveConv(ctx, a, args[0])
			if err != nil {
				return err
			}
			var seq int64
			if len(args) > 1 {
				seq, _ = strconv.ParseInt(args[1], 10, 64)
			} else {
				msgs, lerr := a.cl.ListMessages(ctx, conv.ID, 0, 1)
				if lerr != nil {
					return lerr
				}
				if len(msgs) > 0 {
					seq = msgs[len(msgs)-1].Seq
				}
			}
			return a.cl.MarkRead(ctx, conv.ID, seq)
		},
	}
}

// ---------------------------------------------------------------------------
// contacts / presence
// ---------------------------------------------------------------------------

func newContactsCmd() *cobra.Command {
	var connectCode string
	cmd := &cobra.Command{
		Use:   "contacts [search]",
		Short: "Search users on this server",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := loadApp(true)
			if err != nil {
				return err
			}
			q := ""
			if len(args) == 1 {
				q = args[0]
			}
			ctx, cancel := ctxTimeout(20 * time.Second)
			defer cancel()
			var users []core.PublicUser
			if connectCode != "" && q != "" {
				if info, ierr := a.cl.ConnectInfo(ctx, q); ierr == nil && info.Protected {
					verifier, verr := cryptoeng.RoomCodeVerifier(connectCode, info.ConnectSalt)
					if verr != nil {
						return verr
					}
					users, err = a.cl.SearchUsersEx(ctx, q, verifier)
				} else {
					users, err = a.cl.SearchUsers(ctx, q)
				}
			} else {
				users, err = a.cl.SearchUsers(ctx, q)
			}
			if err != nil {
				return err
			}
			out := outW(cmd)
			if len(users) == 0 {
				fmt.Fprintln(out, "(no users found)")
				return nil
			}
			for _, u := range users {
				tags := ""
				if u.Guest {
					tags += " [guest]"
				}
				if u.NoPassword {
					tags += " [no-password]"
				}
				fmt.Fprintf(out, "@%-24s %-24s role=%s%s id=%s\n", u.Username, u.DisplayName, u.Role, tags, u.ID)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&connectCode, "connect-code", "", "connect password for a protected user you are searching for by exact username")
	return cmd
}

var presenceStatuses = map[string]bool{"online": true, "away": true, "dnd": true, "offline": true}

func newPresenceCmd() *cobra.Command {
	run := func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return fmt.Errorf("usage: ciphy presence <online|away|dnd|offline>")
		}
		status := strings.ToLower(args[0])
		if status == "set" && len(args) > 1 {
			status = strings.ToLower(args[1])
		}
		if !presenceStatuses[status] {
			return fmt.Errorf("invalid presence %q (want online|away|dnd|offline)", status)
		}
		a, err := loadApp(true)
		if err != nil {
			return err
		}
		ctx, cancel := ctxTimeout(20 * time.Second)
		defer cancel()
		if err := a.cl.SetPresence(ctx, status); err != nil {
			return err
		}
		fmt.Fprintf(outW(cmd), "Presence set to %s.\n", status)
		return nil
	}
	cmd := &cobra.Command{
		Use:   "presence [set] <online|away|dnd|offline>",
		Short: "Set your presence status",
		Args:  cobra.MinimumNArgs(1),
		RunE:  run,
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "set <online|away|dnd|offline>",
		Short: "Set your presence status (alias of the parent command)",
		Args:  cobra.ExactArgs(1),
		RunE:  run,
	})
	return cmd
}
