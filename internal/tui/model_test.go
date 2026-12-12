package tui

// Model / line-mode tests (package tui, internal: sees unexported model).
//
// TestLineModeRoundTrip and TestRunFallsBackToLineMode swap the os.Stdin /
// os.Stdout globals, so they must NOT call t.Parallel. Run dispatches to
// line mode whenever stdin/stdout are not terminals (tui.go Run), and
// line.go reads os.Stdin and writes os.Stdout directly, which is exactly
// what the pipe swap drives.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Bvesroy/ciphy/internal/client"
	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/Bvesroy/ciphy/internal/cryptoeng"
	"github.com/Bvesroy/ciphy/internal/server"
	"github.com/Bvesroy/ciphy/internal/store"
)

const cipherTestPassword = "long-correct-password-123"

// ---------------------------------------------------------------------------
// harness: real server (memory store + temp FileDir), real clients
// ---------------------------------------------------------------------------

type cipherTestUser struct {
	keys *cryptoeng.DeviceKeys
	auth *client.AuthResult
	cfg  *client.Config
	c    *client.Client
}

// registerCipherTestUser generates device keys, registers through the real
// client against a real server, and returns an authed client built via
// client.New(Config{ServerURL, Token, UserID, DeviceID, Username}).
func registerCipherTestUser(t *testing.T, baseURL, username string) cipherTestUser {
	t.Helper()
	keys, err := cryptoeng.GenerateDeviceKeys()
	if err != nil {
		t.Fatalf("GenerateDeviceKeys(%s): %v", username, err)
	}
	anon := client.New(client.Config{ServerURL: baseURL})
	auth, err := anon.Register(context.Background(), username, username,
		cipherTestPassword, "test-device", keys.X25519PublicB64(), keys.Ed25519PublicB64())
	if err != nil {
		t.Fatalf("Register(%s): %v", username, err)
	}
	if auth.Token == "" || auth.User.ID == "" || auth.Device.ID == "" {
		t.Fatalf("Register(%s): incomplete auth result %+v", username, auth)
	}
	cfg := &client.Config{
		ServerURL: baseURL,
		Token:     auth.Token,
		UserID:    auth.User.ID,
		DeviceID:  auth.Device.ID,
		Username:  username,
	}
	return cipherTestUser{keys: keys, auth: auth, cfg: cfg, c: client.New(*cfg)}
}

type cipherTestEnv struct {
	alice cipherTestUser
	bob   cipherTestUser
	dm    *core.Conversation
}

// setupCipherTestUsers starts a real httptest server (memory store, temp
// FileDir), registers alice+bob, and opens the alice<->bob DM (alice side).
func setupCipherTestUsers(t *testing.T) cipherTestEnv {
	t.Helper()
	srv, err := server.New(server.Config{Store: store.NewMemory(), FileDir: t.TempDir()})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	t.Cleanup(func() { _ = srv.Close() })

	alice := registerCipherTestUser(t, ts.URL, "alice")
	bob := registerCipherTestUser(t, ts.URL, "bob")

	dm, err := alice.c.FindOrCreateDM(context.Background(), bob.auth.User.ID)
	if err != nil {
		t.Fatalf("alice FindOrCreateDM(bob): %v", err)
	}
	if dm.ID == "" {
		t.Fatalf("alice FindOrCreateDM(bob): empty conversation id: %+v", dm)
	}
	return cipherTestEnv{alice: alice, bob: bob, dm: dm}
}

// bobVault returns a vault holding bob's generated device keys, as Run's
// vault argument expects (line.go only needs it for E2EE conversations;
// the DM here is plaintext, but passing a real vault keeps the wiring
// honest if that changes).
func bobVault(t *testing.T, env cipherTestEnv) *cryptoeng.Vault {
	t.Helper()
	v := cryptoeng.NewVault(filepath.Join(t.TempDir(), "vault-bob"))
	if err := v.SaveKeys(env.bob.keys); err != nil {
		t.Fatalf("vault SaveKeys(bob): %v", err)
	}
	return v
}

// runWithPipedStdio swaps os.Stdin/os.Stdout for pipes prefilled with input,
// runs fn under a 10s context/timeout guard, restores the globals, and
// returns everything written to stdout. Not parallel-safe (globals).
func runWithPipedStdio(t *testing.T, input string, fn func(ctx context.Context) error) (string, error) {
	t.Helper()
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe(stdin): %v", err)
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe(stdout): %v", err)
	}
	// Input is tiny (<< pipe capacity), so this write cannot block even
	// though the reader (Run) has not started yet. Closing stdinW gives
	// Run its EOF after the prefilled lines.
	if _, err := io.WriteString(stdinW, input); err != nil {
		t.Fatalf("prefill stdin pipe: %v", err)
	}
	if err := stdinW.Close(); err != nil {
		t.Fatalf("close stdin pipe writer: %v", err)
	}

	oldStdin, oldStdout := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = stdinR, stdoutW

	var buf bytes.Buffer
	copyDone := make(chan struct{})
	go func() {
		defer close(copyDone)
		_, _ = io.Copy(&buf, stdoutR)
	}()

	runErr := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- fn(ctx) }()
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			return fmt.Errorf("Run did not return within 10s: %w", ctx.Err())
		}
	}()

	os.Stdin, os.Stdout = oldStdin, oldStdout
	_ = stdoutW.Close()
	<-copyDone
	_ = stdinR.Close()
	_ = stdoutR.Close()
	return buf.String(), runErr
}

var ansiEscapeRe = regexp.MustCompile("\x1b\\[[0-9;]*[A-Za-z]")

// stripANSISequences removes lipgloss styling so View() substring checks
// hold whether or not the test binary emitted colour codes.
func stripANSISequences(s string) string {
	return ansiEscapeRe.ReplaceAllString(s, "")
}

// ---------------------------------------------------------------------------
// 1. Line-mode round trip through a real server
// ---------------------------------------------------------------------------

// Swaps the global stdio — do NOT add t.Parallel here.
func TestLineModeRoundTrip(t *testing.T) {
	env := setupCipherTestUsers(t)
	ctx := context.Background()

	if _, err := env.alice.c.SendText(ctx, env.dm.ID, "hello tui", client.SendOptions{}); err != nil {
		t.Fatalf("alice SendText(hello tui): %v", err)
	}

	out, err := runWithPipedStdio(t, "/open 1\nsecond line\n/quit\n", func(ctx context.Context) error {
		return Run(ctx, env.bob.c, env.bob.cfg, bobVault(t, env), "")
	})
	if err != nil {
		t.Fatalf("Run(line mode): %v\nstdout:\n%s", err, out)
	}
	if !strings.Contains(out, "hello tui") {
		t.Fatalf("line-mode stdout does not contain history message %q:\n%s", "hello tui", out)
	}
	if !strings.Contains(out, "sent (seq") {
		t.Fatalf("line-mode stdout does not acknowledge sending %q:\n%s", "second line", out)
	}

	msgs, err := env.alice.c.ListMessages(ctx, env.dm.ID, 0, 50)
	if err != nil {
		t.Fatalf("alice ListMessages: %v", err)
	}
	found := false
	for _, m := range msgs {
		if m.Body == "second line" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("alice ListMessages does not contain bob's line-mode message %q; got %+v", "second line", msgs)
	}
}

// ---------------------------------------------------------------------------
// 2. Bubble model: View (list + chat) and cursor movement
// ---------------------------------------------------------------------------

func TestModelViewListAndChat(t *testing.T) {
	env := setupCipherTestUsers(t)

	convs := []core.Conversation{
		{
			ID:   env.dm.ID,
			Kind: core.KindDM,
			Name: "alice",
			Members: []core.Member{
				{UserID: env.alice.auth.User.ID},
				{UserID: env.bob.auth.User.ID},
			},
		},
		{ID: "conv-fixed-2", Kind: "group", Name: "team-chat"},
	}
	// Exact model fields per internal/tui/bubble.go (model struct):
	// ctx, c, cfg, v, w, h, state, convs, cursor, open, msgs, ...
	m := &model{
		ctx:   context.Background(),
		c:     env.bob.c,
		cfg:   env.bob.cfg,
		w:     100,
		h:     30,
		state: stateList,
		convs: convs,
	}

	listView := stripANSISequences(m.View())
	if !strings.Contains(listView, "alice") {
		t.Fatalf("list View() does not contain conversation name %q:\n%s", "alice", listView)
	}
	if !strings.Contains(listView, "team-chat") {
		t.Fatalf("list View() does not contain second conversation %q:\n%s", "team-chat", listView)
	}

	// Cursor movement: tea.KeyMsg{Type: tea.KeyDown}.String() == "down"
	// in bubbletea v1, which handleKey maps to cursor++ in stateList.
	down := tea.KeyMsg{Type: tea.KeyDown}
	if got := down.String(); got != "down" {
		t.Fatalf("tea.KeyMsg{Type: tea.KeyDown}.String() = %q, want %q", got, "down")
	}
	if m.cursor != 0 {
		t.Fatalf("precondition: cursor = %d, want 0", m.cursor)
	}
	if _, _ = m.handleKey(down); m.cursor != 1 {
		t.Fatalf("after KeyDown in stateList: cursor = %d, want 1", m.cursor)
	}
	// Cursor is clamped at the bottom of the list.
	if _, _ = m.handleKey(down); m.cursor != 1 {
		t.Fatalf("after second KeyDown at bottom: cursor = %d, want clamped 1", m.cursor)
	}

	// Chat state renders the open conversation and its messages.
	m.state = stateChat
	m.open = &convs[0]
	m.msgs = []core.Message{
		{
			ID:             "msg-fixed-1",
			ConversationID: convs[0].ID,
			SenderID:       env.alice.auth.User.ID,
			Seq:            1,
			Kind:           "text",
			Body:           "model view hello",
		},
	}
	chatView := stripANSISequences(m.View())
	if !strings.Contains(chatView, "model view hello") {
		t.Fatalf("chat View() does not contain message body %q:\n%s", "model view hello", chatView)
	}
	if !strings.Contains(chatView, "alice") {
		t.Fatalf("chat View() does not contain open conversation label %q:\n%s", "alice", chatView)
	}
}

// ---------------------------------------------------------------------------
// 3. Non-terminal stdin falls back to line mode and exits cleanly on /quit
// ---------------------------------------------------------------------------

// Swaps the global stdio — do NOT add t.Parallel here.
func TestRunFallsBackToLineMode(t *testing.T) {
	env := setupCipherTestUsers(t)
	if _, err := env.alice.c.SendText(context.Background(), env.dm.ID, "fallback hello", client.SendOptions{}); err != nil {
		t.Fatalf("alice SendText(fallback hello): %v", err)
	}

	out, err := runWithPipedStdio(t, "/quit\n", func(ctx context.Context) error {
		return Run(ctx, env.bob.c, env.bob.cfg, bobVault(t, env), "")
	})
	if err != nil {
		t.Fatalf("Run(non-terminal stdin) = %v, want nil (line-mode fallback, no hang)\nstdout:\n%s", err, out)
	}
	if !strings.Contains(out, "conversations") {
		t.Fatalf("line-mode fallback output does not list conversations:\n%s", out)
	}
	// NB: the server stores DM Name = the peer's username at creation
	// time (alice created this DM, so Name == "bob"), and convLabel
	// prefers Name — bob therefore sees his own username as the label.
	if !strings.Contains(out, "bob (dm)") {
		t.Fatalf("line-mode fallback output does not contain the DM row %q:\n%s", "bob (dm)", out)
	}
}
