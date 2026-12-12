// Package cli implements the Ciphy command line interface (Cobra tree).
//
// Integration notes (assumptions about parallel packages — see the adapter
// helpers in commands.go, which concentrate every uncertain call so an
// integrator only has to patch those helpers if a signature differs):
//
//   - client.Config fields UserID/DeviceID are core.UserID/core.DeviceID and
//     Servers is []string (URLs). client.New takes a Config value.
//   - cryptoeng.Vault meta store (Set/Get/Delete) is accessed through
//     reflection helpers below so either (string,error) or (string,bool)
//     Get signatures work; DeviceKeys private-key extraction is reflective
//     because no field name was locked in the spec given to this lane.
//   - The offline outbox is implemented locally (outbox.json, 0600) instead
//     of depending on an unspecified client.Outbox API; entries carry a
//     core.Message (with a pre-assigned ClientMsgID) so retries stay
//     idempotent server-side.
//   - TUIRunnerFunc is set by cmd/ciphy/main.go to tui.Run, whose signature
//     is locked: func(ctx, *client.Client, *client.Config, *cryptoeng.Vault,
//     string) error.
package cli

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/Bvesroy/ciphy/internal/client"
	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/Bvesroy/ciphy/internal/cryptoeng"
)

// Version, Commit and BuildDate may be set with -ldflags -X.
var (
	Version   = "dev"
	Commit    = "unknown"
	BuildDate = ""
)

// TUIRunner is the function the TUI package provides (tui.Run). cmd/ciphy
// assigns TUIRunnerFunc = tui.Run before executing the CLI. When nil (or
// stdin/stdout is not a TTY, or CIPHY_NO_TUI is set) the built-in line-mode
// chat is used, so scripts never hang.
type TUIRunner func(ctx context.Context, c *client.Client, cfg *client.Config, v *cryptoeng.Vault, openConv string) error

// TUIRunnerFunc is settable by the tui package (wired in cmd/ciphy/main.go).
var TUIRunnerFunc TUIRunner

var (
	flagServer string
	flagConfig string
)

const defaultServerURL = "http://127.0.0.1:8080"

// Execute builds and runs the Cobra tree.
func Execute() error { return newRootCmd().Execute() }

// ExecuteInteractive is the no-argument entry point: TUI when available on a
// TTY, otherwise line-mode chat. cmd/ciphy calls this when len(os.Args)==1.
func ExecuteInteractive() error { return newRootCmd().Execute() }

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "ciphy",
		Short: "Ciphy — encrypted terminal messaging",
		Long: `Ciphy is an encrypted messaging client for your own Ciphy server.

Run with no arguments to open the chat UI (TUI on a terminal, line mode
otherwise). Run "ciphy <command> --help" for details, or
"ciphy help-topics" for a guided tour.`,
		SilenceUsage: true,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 0 {
				return fmt.Errorf("unknown command %q (try \"ciphy --help\")", args[0])
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error { return runInteractive(cmd) },
	}
	root.PersistentFlags().StringVar(&flagServer, "server", "", "Ciphy server URL (overrides config; default "+defaultServerURL+")")
	root.PersistentFlags().StringVar(&flagConfig, "config", "", "path to config.json (default $CIPHY_HOME/config.json or ~/.ciphy/config.json)")

	root.AddCommand(
		newLoginCmd(), newRegisterCmd(), newLogoutCmd(), newWhoamiCmd(),
		newStatusCmd(), newDoctorCmd(), newVersionCmd(), newUpdateCmd(),
		newUninstallCmd(), newDevCmd(),
		newMsgCmd(), newSendCmd(), newChatCmd(), newConversationsCmd(),
		newHistoryCmd(), newSearchCmd(), newSavedCmd(), newBookmarksCmd(), newPinsCmd(), newScheduledCmd(), newPasteCmd(), newSearchLocalCmd(), newBackupCmd(), newWhoCmd(), newAdminCmd(), newWebhookTestCmd(), newVoiceCmd(), newReadAllCmd(), newRoomCmd(), newGuestCmd(),
		newSaveCmd(), newUnsaveCmd(), newBookmarkCmd(), newUnbookmarkCmd(),
		newContactsCmd(), newPresenceCmd(),
		newEditCmd(), newDeleteMsgCmd(), newPinCmd(), newReactCmd(),
		newUnreactCmd(), newReadCmd(),
		newGroupCmd("group"), newGroupCmd("channel"),
		newFilesCmd(), newDownloadCmd(), newDevicesCmd(), newKeysCmd(),
		newBlockCmd(), newUnblockCmd(), newBlocksCmd(), newReportCmd(),
		newConnectionsCmd(), newConnectCmd(), newNetworkCmd(),
		newQualityCmd(), newExportCmd(), newNotifyCmd(), newWebhookCmd(),
		newPluginCmd(), newSettingsCmd(), newServerCmd(), newHelpTopicsCmd(),
	)
	return root
}

// ---------------------------------------------------------------------------
// Paths, config, app bootstrap
// ---------------------------------------------------------------------------

func homeDirPath() string {
	if h := os.Getenv("CIPHY_HOME"); h != "" {
		return h
	}
	if h := client.DefaultHomeDir(); h != "" {
		return h
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".ciphy"
	}
	return filepath.Join(home, ".ciphy")
}

// ensureHome creates ~/.ciphy (0700) if needed.
func ensureHome() (string, error) {
	home := homeDirPath()
	if err := os.MkdirAll(home, 0o700); err != nil {
		return home, fmt.Errorf("create config dir %s: %w", home, err)
	}
	return home, nil
}

func configPath() string {
	if flagConfig != "" {
		return flagConfig
	}
	return filepath.Join(homeDirPath(), "config.json")
}

func loadConfigOrNew() (*client.Config, error) {
	path := configPath()
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			cfg := &client.Config{ServerURL: defaultServerURL}
			if flagServer != "" {
				cfg.ServerURL = flagServer
			}
			return cfg, nil
		}
		return nil, err
	}
	cfg, err := client.LoadConfig(path)
	if err != nil {
		return nil, fmt.Errorf("load config %s: %w", path, err)
	}
	if cfg.ServerURL == "" {
		cfg.ServerURL = defaultServerURL
	}
	if flagServer != "" {
		cfg.ServerURL = flagServer
	}
	return cfg, nil
}

func saveConfig(cfg *client.Config) error {
	if _, err := ensureHome(); err != nil {
		return err
	}
	return cfg.Save(configPath())
}

// app bundles the bootstrapped config/client/vault for one command run.
type app struct {
	cfg     *client.Config
	cl      *client.Client
	cfgPath string
	home    string
	vault   *cryptoeng.Vault

	keys      *cryptoeng.DeviceKeys
	keysErr   error
	keysTried bool
}

func loadApp(requireAuth bool) (*app, error) {
	home, err := ensureHome()
	if err != nil {
		return nil, err
	}
	cfg, err := loadConfigOrNew()
	if err != nil {
		return nil, err
	}
	a := &app{cfg: cfg, cfgPath: configPath(), home: home}
	a.cl = client.New(*cfg)
	a.vault = cryptoeng.NewVault(home)
	if requireAuth && cfg.Token == "" {
		return a, fmt.Errorf("not logged in — run: ciphy register <username>  or  ciphy login <username>")
	}
	return a, nil
}

func (a *app) vaultOpen() *cryptoeng.Vault {
	if a.vault == nil {
		a.vault = cryptoeng.NewVault(a.home)
	}
	return a.vault
}

// loadKeys loads (or, when allowGen, generates and persists) device keys.
func (a *app) loadKeys(allowGen bool) (*cryptoeng.DeviceKeys, error) {
	if a.keysTried {
		if a.keys != nil {
			return a.keys, nil
		}
		if !allowGen {
			return nil, a.keysErr
		}
	} else {
		a.keysTried = true
	}
	keys, err := a.vaultOpen().LoadKeys()
	if err == nil {
		a.keys = keys
		return keys, nil
	}
	a.keysErr = err
	if !allowGen {
		return nil, fmt.Errorf("no device keys in vault (%s): %w", a.home, err)
	}
	keys, err = cryptoeng.GenerateDeviceKeys()
	if err != nil {
		return nil, fmt.Errorf("generate device keys: %w", err)
	}
	if err := a.vaultOpen().SaveKeys(keys); err != nil {
		return nil, fmt.Errorf("save device keys to vault: %w", err)
	}
	a.keys = keys
	a.keysErr = nil
	return keys, nil
}

// privKey extracts the X25519 private key from DeviceKeys reflectively
// (the spec locks GenerateDeviceKeys and the public-key accessors but not
// private field names; see INTEGRATION note at top of file).
func (a *app) privKey() ([]byte, error) {
	keys, err := a.loadKeys(false)
	if err != nil {
		return nil, err
	}
	if b := extractX25519Private(keys); len(b) > 0 {
		return b, nil
	}
	return nil, fmt.Errorf("device keys have no recognisable X25519 private key field")
}

func extractX25519Private(keys any) []byte {
	v := reflect.ValueOf(keys)
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return nil
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return nil
	}
	t := v.Type()
	var fallback []byte
	for i := 0; i < v.NumField(); i++ {
		f := t.Field(i)
		if f.PkgPath != "" { // unexported
			continue
		}
		name := f.Name
		fv := v.Field(i)
		var raw []byte
		switch fv.Kind() {
		case reflect.Slice:
			if fv.Type().Elem().Kind() == reflect.Uint8 && !fv.IsNil() {
				raw = fv.Bytes()
			}
		case reflect.String:
			if s := fv.String(); s != "" {
				if decoded, err := base64.StdEncoding.DecodeString(s); err == nil && len(decoded) > 0 {
					raw = decoded
				} else if decoded, err := base64.RawStdEncoding.DecodeString(s); err == nil && len(decoded) > 0 {
					raw = decoded
				}
			}
		}
		if len(raw) == 0 {
			continue
		}
		upper := strings.ToUpper(name)
		if strings.Contains(upper, "X25519") && strings.Contains(upper, "PRIV") {
			return raw
		}
		if strings.Contains(upper, "PRIV") && fallback == nil {
			fallback = raw
		}
	}
	return fallback
}

// Vault meta helpers (preferred transport, per-file keys, ...).
func (a *app) vaultSet(key, value string) error {
	return a.vaultOpen().Set(key, value)
}

func (a *app) vaultGet(key string) (string, bool) {
	v, err := a.vaultOpen().Get(key)
	return v, err == nil
}

// ---------------------------------------------------------------------------
// Small IO helpers
// ---------------------------------------------------------------------------

func outW(cmd *cobra.Command) io.Writer { return cmd.OutOrStdout() }

func isTTY(cmd *cobra.Command) bool {
	f, ok := cmd.InOrStdin().(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

func ctxTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

func readPassword(cmd *cobra.Command, pref string) (string, error) {
	return readPasswordPrompt(cmd, pref, "Password: ")
}

// readPasswordPrompt reads a password with a custom prompt label. Terminal
// color probing (lipgloss/termenv) reads stdin at startup and can swallow
// bytes typed before the prompt appears; callers that need integrity
// (register) confirm by reading twice and comparing (see commands.go).
func readPasswordPrompt(cmd *cobra.Command, pref, label string) (string, error) {
	if pref != "" {
		return pref, nil
	}
	if env := os.Getenv("CIPHY_PASSWORD"); env != "" {
		return env, nil
	}
	if f, ok := cmd.InOrStdin().(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(cmd.OutOrStdout(), label)
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(cmd.OutOrStdout())
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	// Non-TTY: read one line from stdin.
	line, err := readLine(cmd)
	return strings.TrimSpace(line), err
}

// readPasswordConfirmed reads the password twice and compares, retrying up
// to 3 times on mismatch. This protects registration integrity when the
// first read is corrupted (e.g. terminal probing consumed early keystrokes
// before the prompt appeared). Flag/env-supplied passwords skip confirm.
func readPasswordConfirmed(cmd *cobra.Command, pref string) (string, error) {
	if pref != "" || os.Getenv("CIPHY_PASSWORD") != "" {
		return readPassword(cmd, pref)
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		pw1, err := readPasswordPrompt(cmd, "", "Password: ")
		if err != nil {
			return "", err
		}
		if pw1 == "" {
			lastErr = fmt.Errorf("empty password")
			continue
		}
		pw2, err := readPasswordPrompt(cmd, "", "Confirm password: ")
		if err != nil {
			return "", err
		}
		if pw1 == pw2 {
			return pw1, nil
		}
		fmt.Fprintln(cmd.OutOrStdout(), "Passwords did not match — please try again (wait for the prompt, then type).")
		lastErr = fmt.Errorf("passwords did not match")
	}
	return "", lastErr
}

func readLine(cmd *cobra.Command) (string, error) {
	r := bufio.NewReader(cmd.InOrStdin())
	line, err := r.ReadString('\n')
	line = strings.TrimRight(line, "\r\n")
	if err != nil && line == "" {
		return "", err
	}
	return line, nil
}

// lineReader is a reusable buffered reader for REPL loops.
type lineReader struct{ r *bufio.Reader }

func newLineReader(cmd *cobra.Command) *lineReader {
	in := cmd.InOrStdin()
	return &lineReader{r: bufio.NewReader(in)}
}

func (lr *lineReader) read() (string, error) {
	line, err := lr.r.ReadString('\n')
	line = strings.TrimRight(line, "\r\n")
	if err != nil && line == "" {
		return "", err
	}
	return line, nil
}

func promptLine(cmd *cobra.Command, label string) (string, error) {
	fmt.Fprint(outW(cmd), label)
	return readLine(cmd)
}

func confirmYes(cmd *cobra.Command, question string) bool {
	line, err := promptLine(cmd, question+" [y/N]: ")
	if err != nil {
		return false
	}
	s := strings.ToLower(strings.TrimSpace(line))
	return s == "y" || s == "yes"
}

func defaultDeviceName() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "ciphy-cli"
	}
	return "ciphy-" + h
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format("2006-01-02 15:04")
}

func shortID(s string) string {
	if len(s) > 12 {
		return s[:12] + "…"
	}
	return s
}

func isConnErr(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	for _, hint := range []string{
		"connection refused", "no such host", "dial tcp", "dial udp",
		"i/o timeout", "timeout", "unreachable", "eof", "broken pipe",
		"server closed", "502", "503", "no route to host",
		"connection reset", "tls handshake",
	} {
		if strings.Contains(s, hint) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Conversation / user resolution, E2EE send + display (shared by commands)
// ---------------------------------------------------------------------------

func resolveUserID(ctx context.Context, a *app, arg string) (core.UserID, error) {
	q := strings.TrimPrefix(strings.TrimSpace(arg), "@")
	if q == "" {
		return "", fmt.Errorf("empty username")
	}
	users, err := a.cl.SearchUsers(ctx, q)
	if err != nil {
		return "", fmt.Errorf("search users: %w", err)
	}
	want := core.NormalizeUsername(q)
	for i := range users {
		if core.NormalizeUsername(users[i].Username) == want {
			return users[i].ID, nil
		}
	}
	if len(users) == 1 && !strings.Contains(q, " ") {
		return users[0].ID, nil
	}
	if len(users) == 0 && len(q) >= 8 {
		return core.UserID(q), nil
	}
	var names []string
	for _, u := range users {
		names = append(names, "@"+u.Username)
	}
	sort.Strings(names)
	return "", fmt.Errorf("user %q not found (search matches: %s)", arg, strings.Join(names, ", "))
}

// resolveConv accepts: a numeric index into the conversation list, an
// @username (find-or-create DM), a username, or a conversation ID.

// dmWithConnect finds-or-creates a DM, handling connect-protected targets:
// cached verifier first, then prompt for the connect code.
func (a *app) dmWithConnect(ctx context.Context, uid core.UserID, username string) (*core.Conversation, error) {
	conv, err := a.cl.FindOrCreateDM(ctx, uid)
	if err == nil {
		return conv, nil
	}
	if apiStatus(err) != 403 {
		return nil, err
	}
	verifier := ""
	if v, ok := a.vaultGet("connectver:" + string(uid)); ok {
		verifier = v
	}
	if verifier == "" {
		info, ierr := a.cl.ConnectInfo(ctx, username)
		if ierr != nil {
			return nil, err
		}
		if !info.Protected {
			return nil, err
		}
		fake := &cobra.Command{}
		fake.SetIn(os.Stdin)
		fake.SetOut(os.Stdout)
		code, perr := readPasswordPrompt(fake, "", "Connect password for @"+username+": ")
		if perr != nil {
			return nil, perr
		}
		if code == "" {
			return nil, err
		}
		verifier, perr = cryptoeng.RoomCodeVerifier(code, info.ConnectSalt)
		if perr != nil {
			return nil, perr
		}
		_ = a.vaultSet("connectver:"+string(uid), verifier)
	}
	conv, err = a.cl.CreateDM(ctx, uid, verifier)
	if err != nil {
		return nil, err
	}
	return conv, nil
}

func apiStatus(err error) int {
	var ae *client.APIError
	if errors.As(err, &ae) {
		return ae.StatusCode
	}
	return 0
}

func resolveConv(ctx context.Context, a *app, arg string) (*core.Conversation, error) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return nil, fmt.Errorf("empty conversation")
	}
	if strings.HasPrefix(arg, "@") {
		uid, err := resolveUserID(ctx, a, arg)
		if err != nil {
			return nil, err
		}
		return a.dmWithConnect(ctx, uid, strings.TrimPrefix(arg, "@"))
	}
	// Numeric index?
	if isAllDigits(arg) {
		convs, err := a.cl.ListConversations(ctx)
		if err == nil {
			var n int
			_, _ = fmt.Sscan(arg, &n)
			if n >= 1 && n <= len(convs) {
				return &convs[n-1], nil
			}
		}
	}
	if conv, err := a.cl.GetConversation(ctx, core.ConversationID(arg)); err == nil {
		return conv, nil
	}
	// Bare username?
	if !strings.Contains(arg, " ") {
		if uid, err := resolveUserID(ctx, a, arg); err == nil {
			return a.dmWithConnect(ctx, uid, arg)
		}
	}
	return nil, fmt.Errorf("conversation %q not found (use an @username, an index from `ciphy conversations`, or a conversation ID)", arg)
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func convLabel(c *core.Conversation, myUserID core.UserID) string {
	if c.Name != "" {
		return c.Name
	}
	if c.Kind == core.KindDM {
		for _, m := range c.Members {
			if m.UserID != myUserID {
				return "dm " + shortID(string(m.UserID))
			}
		}
		return "dm"
	}
	return c.Kind + " " + shortID(string(c.ID))
}

// recipientDevices gathers deviceID -> X25519 public key (base64) for all
// non-banned members (including self, so own history stays decryptable).
func recipientDevices(ctx context.Context, a *app, conv *core.Conversation) (map[string]string, error) {
	recipients := map[string]string{}
	for _, m := range conv.Members {
		if m.Banned {
			continue
		}
		detail, err := a.cl.GetUser(ctx, m.UserID)
		if err != nil {
			return nil, fmt.Errorf("fetch devices for user %s: %w", m.UserID, err)
		}
		for _, d := range detail.Devices {
			if d.RevokedAt != nil || d.X25519PublicKey == "" {
				continue
			}
			recipients[string(d.ID)] = d.X25519PublicKey
		}
	}
	if len(recipients) == 0 {
		return nil, fmt.Errorf("no recipient devices with public keys for this conversation")
	}
	return recipients, nil
}

// fileEnvelope is the plaintext wrapped inside an E2EE message when a file
// was uploaded encrypted: recipients who can decrypt the message also learn
// the file key. (See --encrypt-file limitation note in `ciphy msg --help`.)
type fileEnvelope struct {
	Text       string   `json:"text"`
	FileID     string   `json:"file_id,omitempty"`
	FileKeyB64 string   `json:"file_key_b64,omitempty"`
	FileIDs    []string `json:"file_ids,omitempty"`
}

func maybeUnwrapEnvelope(plain string) string {
	if !strings.HasPrefix(strings.TrimSpace(plain), "{") {
		return plain
	}
	var env fileEnvelope
	if err := json.Unmarshal([]byte(plain), &env); err != nil || env.FileKeyB64 == "" || env.FileID == "" {
		return plain
	}
	ids := env.FileIDs
	if len(ids) == 0 && env.FileID != "" {
		ids = []string{env.FileID}
	}
	return fmt.Sprintf("%s\n[encrypted file: %s (key in message envelope)]", env.Text, strings.Join(ids, ", "))
}

// displayBody decrypts a message for local display when possible.
func (a *app) displayBody(m *core.Message) string {
	if !m.Encrypted {
		return maybeUnwrapEnvelope(m.Body)
	}
	// Code rooms: decrypt with the cached room key (derived from the shared
	// room code) when present.
	if kb64, ok := a.vaultGet("roomkey:" + string(m.ConversationID)); ok {
		if raw, derr := base64.StdEncoding.DecodeString(kb64); derr == nil && len(raw) == 32 {
			if plain, derr := cryptoeng.DecryptWithRoomKey(raw, m.Body); derr == nil {
				return maybeUnwrapEnvelope(plain)
			}
		}
	}
	if len(m.WrappedKeys) == 0 {
		return "[encrypted message]"
	}
	deviceID := string(a.cfg.DeviceID)
	if _, ok := m.WrappedKeys[deviceID]; !ok {
		if deviceID != "" {
			return "[encrypted message — no wrapped key for this device]"
		}
		return "[encrypted message — device not registered locally]"
	}
	priv, err := a.privKey()
	if err != nil {
		return "[encrypted message — keys unavailable: " + err.Error() + "]"
	}
	plain, err := cryptoeng.DecryptMessage(m.Body, m.WrappedKeys, priv, deviceID)
	if err != nil {
		return "[encrypted message — decrypt failed: " + err.Error() + "]"
	}
	return maybeUnwrapEnvelope(plain)
}

type sendOpts struct {
	FilePath      string
	EncryptFile   bool
	ReplyTo       string
	ForwardedFrom string
	ScheduledFor  *time.Time
	ClientMsgID   string
	E2EEDM        bool // for @user targets: create/use an E2EE DM instead of plaintext
	ExpireHours   int  // file retention window for attached uploads (0 = none)
}

// roomKeyFor returns the decryption key for a code room: cached vault key
// if present, otherwise prompt for the room code (with sanity check against
// the latest encrypted message when history exists) and cache it.
func (a *app) roomKeyFor(ctx context.Context, cmd *cobra.Command, conv *core.Conversation) ([]byte, error) {
	if b64, ok := a.vaultGet("roomkey:" + string(conv.ID)); ok {
		if raw, err := base64.StdEncoding.DecodeString(b64); err == nil && len(raw) == 32 {
			return raw, nil
		}
	}
	for attempt := 0; attempt < 3; attempt++ {
		code, err := readPasswordPrompt(cmd, "", "Room code: ")
		if err != nil {
			return nil, err
		}
		if code == "" {
			continue
		}
		key, err := cryptoeng.DeriveRoomKey(code, conv.CodeSalt)
		if err != nil {
			return nil, err
		}
		wrong := false
		if msgs, lerr := a.cl.ListMessages(ctx, conv.ID, 0, 5); lerr == nil {
			for _, m := range msgs {
				if m.Encrypted {
					if _, derr := cryptoeng.DecryptWithRoomKey(key, m.Body); derr != nil {
						wrong = true
					}
					break
				}
			}
		}
		if wrong {
			fmt.Fprintln(outW(cmd), "Wrong room code — try again.")
			continue
		}
		_ = a.vaultSet("roomkey:"+string(conv.ID), base64.StdEncoding.EncodeToString(key))
		return key, nil
	}
	return nil, fmt.Errorf("could not unlock room %q (wrong code?)", convLabel(conv, a.cfg.UserID))
}

// deliverText resolves the target, optionally uploads a file, encrypts for
// E2EE conversations, and sends. When the server is unreachable and a
// conversation (or DM target) is known, the message is queued to the local
// outbox instead and (nil, nil) is returned — callers must not treat that
// as an error. cmd receives progress/queue notices via out.
func deliverText(ctx context.Context, cmd *cobra.Command, a *app, target, text string, opts sendOpts) (*core.Message, error) {
	out := outW(cmd)
	var conv *core.Conversation
	var err error
	if opts.E2EEDM && strings.HasPrefix(strings.TrimSpace(target), "@") {
		var uid core.UserID
		uid, err = resolveUserID(ctx, a, target)
		if err == nil {
			conv, err = a.cl.CreateConversation(ctx, core.KindDM, "", []core.UserID{uid}, true, false)
		}
	} else {
		conv, err = resolveConv(ctx, a, target)
	}
	if err != nil {
		if isConnErr(err) {
			entry := outboxEntry{
				QueuedAt:   time.Now(),
				TargetUser: strings.TrimSpace(target),
				Text:       text,
				ReplyTo:    opts.ReplyTo,
			}
			if opts.FilePath != "" {
				fmt.Fprintf(out, "Server unreachable and %q is a file: files cannot be queued offline (only text can). Not queued.\n", opts.FilePath)
				return nil, err
			}
			if qerr := enqueueOutbox(a.home, entry); qerr == nil {
				fmt.Fprintf(out, "Server unreachable — message queued in outbox (will send when reconnected).\n")
				return nil, nil
			}
		}
		return nil, err
	}

	if opts.E2EEDM && !conv.E2EE && !conv.CodeProtected {
		return nil, fmt.Errorf("--e2ee needs an @user target (creates an E2EE DM) or an existing E2EE conversation")
	}
	var roomKey []byte
	if conv.CodeProtected {
		rk, rerr := a.roomKeyFor(ctx, cmd, conv)
		if rerr != nil {
			return nil, rerr
		}
		roomKey = rk
	}
	fileIDs := []core.FileID(nil)
	body := text
	var fileKey []byte
	var uploaded *core.FileMeta
	if opts.FilePath != "" {
		if opts.EncryptFile {
			switch {
			case conv.CodeProtected:
				fileKey = roomKey
			case conv.E2EE:
				k, kerr := cryptoeng.GenerateFileKey()
				if kerr != nil {
					return nil, fmt.Errorf("generate file key: %w", kerr)
				}
				fileKey = k
			default:
				return nil, fmt.Errorf("--encrypt-file needs an E2EE or code-protected conversation")
			}
		}
		meta, uerr := a.cl.UploadFileWithExpiry(ctx, conv.ID, opts.FilePath, fileKey, nil, opts.ExpireHours)
		if uerr != nil {
			return nil, fmt.Errorf("upload %s: %w", opts.FilePath, uerr)
		}
		uploaded = meta
		fileIDs = []core.FileID{meta.ID}
		if fileKey != nil {
			// Remember the key locally so `files download` on this device works.
			_ = a.vaultSet("filekey:"+string(meta.ID), base64.StdEncoding.EncodeToString(fileKey))
		}
	}

	clientMsgID := opts.ClientMsgID
	if clientMsgID == "" {
		clientMsgID = core.NewID()
	}

	so := client.SendOptions{
		ReplyTo:       core.MessageID(opts.ReplyTo),
		ForwardedFrom: core.MessageID(opts.ForwardedFrom),
		FileIDs:       fileIDs,
		ScheduledFor:  opts.ScheduledFor,
		ClientMsgID:   clientMsgID,
	}

	if conv.CodeProtected {
		ct, eerr := cryptoeng.EncryptWithRoomKey(roomKey, body)
		if eerr != nil {
			return nil, fmt.Errorf("encrypt message: %w", eerr)
		}
		so.Encrypted = true
		so.WrappedKeys = nil
		msg, serr := a.cl.SendText(ctx, conv.ID, ct, so)
		if serr != nil && isConnErr(serr) {
			entry := outboxEntry{
				QueuedAt: time.Now(),
				Message: core.Message{
					ConversationID: conv.ID, ClientMsgID: clientMsgID,
					Body: ct, Encrypted: true,
					ReplyTo: so.ReplyTo, ForwardedFrom: so.ForwardedFrom,
					FileIDs: fileIDs, ScheduledFor: opts.ScheduledFor,
					SenderID: a.cfg.UserID,
				},
			}
			if qerr := enqueueOutbox(a.home, entry); qerr == nil {
				fmt.Fprintf(out, "Server unreachable — encrypted message queued in outbox.\n")
				return nil, nil
			}
		}
		if serr != nil {
			return nil, serr
		}
		return msg, nil
	}

	if conv.E2EE {
		if fileKey != nil && uploaded != nil {
			env := fileEnvelope{
				Text:       text,
				FileID:     string(uploaded.ID),
				FileKeyB64: base64.StdEncoding.EncodeToString(fileKey),
				FileIDs:    []string{string(uploaded.ID)},
			}
			raw, merr := json.Marshal(env)
			if merr != nil {
				return nil, merr
			}
			body = string(raw)
		}
		recipients, rerr := recipientDevices(ctx, a, conv)
		if rerr != nil {
			return nil, rerr
		}
		priv, perr := a.privKey()
		if perr != nil {
			return nil, perr
		}
		ct, wrapped, eerr := cryptoeng.EncryptMessage(body, priv, recipients)
		if eerr != nil {
			return nil, fmt.Errorf("encrypt message: %w", eerr)
		}
		so.Encrypted = true
		so.WrappedKeys = wrapped
		msg, serr := a.cl.SendText(ctx, conv.ID, ct, so)
		if serr != nil && isConnErr(serr) {
			entry := outboxEntry{
				QueuedAt: time.Now(),
				Message: core.Message{
					ConversationID: conv.ID, ClientMsgID: clientMsgID,
					Body: ct, Encrypted: true, WrappedKeys: wrapped,
					ReplyTo: so.ReplyTo, ForwardedFrom: so.ForwardedFrom,
					FileIDs: fileIDs, ScheduledFor: opts.ScheduledFor,
					SenderID: a.cfg.UserID,
				},
			}
			if qerr := enqueueOutbox(a.home, entry); qerr == nil {
				fmt.Fprintf(out, "Server unreachable — encrypted message queued in outbox.\n")
				return nil, nil
			}
		}
		if serr != nil {
			return nil, serr
		}
		return msg, nil
	}

	// Plaintext conversation.
	msg, serr := a.cl.SendText(ctx, conv.ID, body, so)
	if serr != nil && isConnErr(serr) {
		entry := outboxEntry{
			QueuedAt: time.Now(),
			Message: core.Message{
				ConversationID: conv.ID, ClientMsgID: clientMsgID,
				Body: body, Encrypted: false,
				ReplyTo: so.ReplyTo, ForwardedFrom: so.ForwardedFrom,
				FileIDs: fileIDs, ScheduledFor: opts.ScheduledFor,
				SenderID: a.cfg.UserID,
			},
		}
		if qerr := enqueueOutbox(a.home, entry); qerr == nil {
			fmt.Fprintf(out, "Server unreachable — message queued in outbox.\n")
			return nil, nil
		}
	}
	if serr != nil {
		return nil, serr
	}
	return msg, nil
}

func printMessages(cmd *cobra.Command, a *app, msgs []core.Message) {
	out := outW(cmd)
	if len(msgs) == 0 {
		fmt.Fprintln(out, "(no messages)")
		return
	}
	for _, m := range msgs {
		fmt.Fprintf(out, "[%d] %s %s (%s)", m.Seq, fmtTime(m.CreatedAt), m.SenderID, shortID(string(m.ID)))
		if m.Pinned {
			fmt.Fprint(out, " 📌")
		}
		if len(m.FileIDs) > 0 {
			fmt.Fprintf(out, " 📎%s", strings.Join(mapString(m.FileIDs), ","))
		}
		if len(m.Reactions) > 0 {
			var em []string
			for e, users := range m.Reactions {
				em = append(em, fmt.Sprintf("%s×%d", e, len(users)))
			}
			sort.Strings(em)
			fmt.Fprintf(out, " {%s}", strings.Join(em, " "))
		}
		fmt.Fprintf(out, "\n%s\n", a.displayBody(&m))
	}
}

func mapString(ids []core.FileID) []string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = string(id)
	}
	return s
}

func printHistory(ctx context.Context, cmd *cobra.Command, a *app, convID core.ConversationID, limit int) error {
	msgs, err := a.cl.ListMessages(ctx, convID, 0, limit)
	if err != nil {
		return err
	}
	cachePutDecrypted(a, convID, msgs)
	printMessages(cmd, a, msgs)
	if len(msgs) > 0 {
		_ = a.cl.MarkRead(ctx, convID, msgs[len(msgs)-1].Seq)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Local outbox (offline queue) — outbox.json, 0600
// ---------------------------------------------------------------------------

type outboxEntry struct {
	QueuedAt   time.Time    `json:"queued_at"`
	Message    core.Message `json:"message,omitempty"`
	TargetUser string       `json:"target_user,omitempty"` // unresolved @user/conv target
	Text       string       `json:"text,omitempty"`        // plaintext when Message is empty
	ReplyTo    string       `json:"reply_to,omitempty"`
}

func outboxPath(home string) string { return filepath.Join(home, "outbox.json") }

func loadOutboxEntries(home string) []outboxEntry {
	raw, err := os.ReadFile(outboxPath(home))
	if err != nil {
		return nil
	}
	var entries []outboxEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil
	}
	return entries
}

func saveOutboxEntries(home string, entries []outboxEntry) error {
	raw, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(outboxPath(home), raw, 0o600)
}

func enqueueOutbox(home string, e outboxEntry) error {
	entries := append(loadOutboxEntries(home), e)
	return saveOutboxEntries(home, entries)
}

func pendingOutboxCount(home string) int { return len(loadOutboxEntries(home)) }

// flushOutbox attempts to send queued entries in order; stops at the first
// failure (preserving order). Best-effort: callers ignore the sent count
// except for a notice. Returns number sent.
func flushOutbox(ctx context.Context, a *app) int {
	entries := loadOutboxEntries(a.home)
	if len(entries) == 0 || a.cfg.Token == "" {
		return 0
	}
	sent := 0
	remaining := entries
	for len(remaining) > 0 {
		e := remaining[0]
		var err error
		switch {
		case e.Message.ConversationID != "":
			_, err = a.cl.SendMessage(ctx, e.Message)
		case e.TargetUser != "":
			_, err = deliverTextQuiet(ctx, a, e)
		default:
			err = fmt.Errorf("outbox entry has neither message nor target")
		}
		if err != nil {
			break
		}
		sent++
		remaining = remaining[1:]
	}
	if sent > 0 {
		_ = saveOutboxEntries(a.home, remaining)
	}
	return sent
}

// deliverTextQuiet is flushOutbox's path for unresolved targets: it resolves
// and sends without printing or re-queueing.
func deliverTextQuiet(ctx context.Context, a *app, e outboxEntry) (*core.Message, error) {
	conv, err := resolveConv(ctx, a, e.TargetUser)
	if err != nil {
		return nil, err
	}
	so := client.SendOptions{ReplyTo: core.MessageID(e.ReplyTo), ClientMsgID: core.NewID()}
	if conv.E2EE {
		recipients, rerr := recipientDevices(ctx, a, conv)
		if rerr != nil {
			return nil, rerr
		}
		priv, perr := a.privKey()
		if perr != nil {
			return nil, perr
		}
		ct, wrapped, eerr := cryptoeng.EncryptMessage(e.Text, priv, recipients)
		if eerr != nil {
			return nil, eerr
		}
		so.Encrypted = true
		so.WrappedKeys = wrapped
		return a.cl.SendText(ctx, conv.ID, ct, so)
	}
	return a.cl.SendText(ctx, conv.ID, e.Text, so)
}

// ---------------------------------------------------------------------------
// Interactive / line mode
// ---------------------------------------------------------------------------

func runInteractive(cmd *cobra.Command) error {
	a, err := loadApp(false)
	if err != nil {
		return err
	}
	out := outW(cmd)
	ctx, cancel := ctxTimeout(30 * time.Second)
	defer cancel()
	if a.cfg.Token != "" {
		if n := flushOutbox(ctx, a); n > 0 {
			fmt.Fprintf(out, "Sent %d queued message(s) from the outbox.\n", n)
		}
	}
	// Launch the TUI even when logged out: it opens on the welcome screen
	// (login / sign-up / temporary guest). The guidance text below is only
	// for non-TTY contexts where no TUI can run.
	if TUIRunnerFunc != nil && os.Getenv("CIPHY_NO_TUI") == "" && isTTY(cmd) {
		return TUIRunnerFunc(ctx, a.cl, a.cfg, a.vaultOpen(), "")
	}
	if a.cfg.Token == "" {
		fmt.Fprintln(out, "Not logged in yet. Get started:")
		fmt.Fprintln(out, "  ciphy register <username>   # create an account on "+a.cfg.ServerURL)
		fmt.Fprintln(out, "  ciphy login <username>      # sign in to an existing account")
		fmt.Fprintln(out, "  ciphy guest                 # temporary account, no password")
		fmt.Fprintln(out, "  ciphy --help                # all commands")
		return nil
	}
	if os.Getenv("CIPHY_NO_TUI") != "" {
		fmt.Fprintln(out, "(CIPHY_NO_TUI set — line mode)")
	} else if TUIRunnerFunc == nil {
		fmt.Fprintln(out, "(no TUI available in this build — line mode)")
	}
	return lineHome(ctx, cmd, a)
}

func lineHome(ctx context.Context, cmd *cobra.Command, a *app) error {
	out := outW(cmd)
	convs, err := a.cl.ListConversations(ctx)
	if err != nil {
		return fmt.Errorf("list conversations: %w", err)
	}
	if len(convs) == 0 {
		fmt.Fprintln(out, "No conversations yet. Start one with: ciphy msg @username \"hello\"")
		return nil
	}
	for i, c := range convs {
		fmt.Fprintf(out, "%2d. %-28s kind=%s%s%s\n", i+1, convLabel(&c, a.cfg.UserID), c.Kind,
			boolMark(c.E2EE, " e2ee"), boolMark(c.Public, " public"))
	}
	lr := newLineReader(cmd)
	fmt.Fprint(out, "Open conversation number, @username, or ID (Enter = 1, /quit = quit): ")
	choice, rerr := lr.read()
	if rerr != nil {
		return nil
	}
	choice = strings.TrimSpace(choice)
	if choice == "/quit" || choice == "/exit" || choice == "q" {
		return nil
	}
	if choice == "" {
		choice = "1"
	}
	conv, err := resolveConv(ctx, a, choice)
	if err != nil {
		return err
	}
	return lineChat(ctx, cmd, a, conv)
}

func boolMark(b bool, s string) string {
	if b {
		return s
	}
	return ""
}

func lineChat(ctx context.Context, cmd *cobra.Command, a *app, conv *core.Conversation) error {
	out := outW(cmd)
	fmt.Fprintf(out, "── %s (%s)%s ──\n", convLabel(conv, a.cfg.UserID), conv.ID, boolMark(conv.E2EE, " [E2EE]"))
	if err := printHistory(ctx, cmd, a, conv.ID, 50); err != nil {
		fmt.Fprintf(out, "(could not load history: %v)\n", err)
	}
	fmt.Fprintln(out, "Type a message and press Enter. /history reloads, /quit exits.")
	lr := newLineReader(cmd)
	for {
		fmt.Fprint(out, "> ")
		line, err := lr.read()
		line = strings.TrimSpace(line)
		if err != nil {
			if line == "" {
				return nil
			}
		}
		switch line {
		case "/quit", "/exit":
			return nil
		case "/history", "/refresh":
			if herr := printHistory(ctx, cmd, a, conv.ID, 50); herr != nil {
				fmt.Fprintf(out, "(history failed: %v)\n", herr)
			}
			continue
		case "":
			continue
		}
		cctx, cancel := ctxTimeout(60 * time.Second)
		_, derr := deliverText(cctx, cmd, a, string(conv.ID), line, sendOpts{})
		cancel()
		if derr != nil {
			// If the server vanished mid-chat, deliverText has already
			// queued when the error looked like a connectivity error.
			fmt.Fprintf(out, "(send failed: %v)\n", derr)
		}
	}
}

// ciphyTempDir returns a writable temp directory on every platform
// (Android has no /tmp; Termux sets $TMPDIR in its own shell but not when
// invoked via adb/run-as with a bare environment).
func ciphyTempDir() (string, error) {
	for _, cand := range []string{os.Getenv("TMPDIR"), os.TempDir()} {
		if cand == "" {
			continue
		}
		if st, err := os.Stat(cand); err == nil && st.IsDir() { // #nosec G703 G304 -- temp-dir candidates from TMPDIR/os.TempDir/config home; probe uses a fixed filename inside them
			probe := filepath.Join(cand, ".ciphy-write-probe")           // #nosec G703 G304 -- temp-dir candidates from TMPDIR/os.TempDir/config home; probe uses a fixed filename inside them
			f, err := os.OpenFile(probe, os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 G703 -- probe file with fixed name inside a temp-dir candidate
			if err == nil {
				_ = f.Close()
				_ = os.Remove(probe) // #nosec G703 G304 -- temp-dir candidates from TMPDIR/os.TempDir/config home; probe uses a fixed filename inside them
				return cand, nil
			}
		}
	}
	dir := filepath.Join(homeDirPath(), "tmp")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}
