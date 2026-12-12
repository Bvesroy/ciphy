// Package tui is Ciphy's interactive terminal interface. Run dispatches to
// the Bubble Tea TUI on real terminals and to a fully functional line-mode
// REPL otherwise (pipes, TERM=dumb, CIPHY_NO_TUI=1), so `ciphy` never hangs
// in scripts. No mouse input is required anywhere.
package tui

import (
	"context"
	"encoding/base64"
	"os"
	"time"

	"github.com/Bvesroy/ciphy/internal/client"
	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/Bvesroy/ciphy/internal/cryptoeng"
	"golang.org/x/term"
)

// Run is the locked entry point wired by cmd/ciphy/main.go
// (cli.TUIRunnerFunc = tui.Run).
func Run(ctx context.Context, c *client.Client, cfg *client.Config, v *cryptoeng.Vault, openConv string) error {
	if cfg == nil {
		snap := c.Config()
		cfg = &snap
	}
	// Best-effort presence: online while the UI is open, offline after.
	_ = c.SetPresence(ctx, "online")
	defer func() {
		bg, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = c.SetPresence(bg, "offline")
	}()
	if os.Getenv("CIPHY_NO_TUI") != "" || os.Getenv("TERM") == "dumb" ||
		!term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return runLine(ctx, c, cfg, v, openConv)
	}
	return runBubble(ctx, c, cfg, v, openConv)
}

// displayBody decrypts an encrypted message: code-room key first (vault
// "roomkey:<convID>"), then per-device wrapped keys.
func displayBody(v *cryptoeng.Vault, cfg *client.Config, convID core.ConversationID, mBody string, encrypted bool, wrapped map[string]string) string {
	if !encrypted {
		return mBody
	}
	if v != nil {
		if kb64, err := v.Get("roomkey:" + string(convID)); err == nil {
			if raw, derr := base64.StdEncoding.DecodeString(kb64); derr == nil && len(raw) == 32 {
				if plain, derr := cryptoeng.DecryptWithRoomKey(raw, mBody); derr == nil {
					return plain
				}
			}
		}
	}
	if v == nil {
		return "[encrypted message]"
	}
	keys, err := v.LoadKeys()
	if err != nil || keys == nil || len(keys.X25519Private) == 0 {
		return "[encrypted message]"
	}
	deviceID := ""
	if cfg != nil {
		deviceID = string(cfg.DeviceID)
	}
	plain, err := cryptoeng.DecryptMessage(mBody, wrapped, keys.X25519Private, deviceID)
	if err != nil {
		return "[encrypted message — cannot decrypt on this device]"
	}
	return plain
}
