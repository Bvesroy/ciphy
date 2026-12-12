package tui

import (
	"path/filepath"
	"testing"

	"github.com/Bvesroy/ciphy/internal/client"
	"github.com/Bvesroy/ciphy/internal/cryptoeng"
)

func TestTruncate(t *testing.T) {
	if got := truncate("hello", 10); got != "hello" {
		t.Fatalf("got %q", got)
	}
	if got := truncate("hello world", 5); got != "hell…" {
		t.Fatalf("got %q", got)
	}
	if got := truncate("hello", 0); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestDisplayBodyPlainAndEncryptedNoKey(t *testing.T) {
	cfg := &client.Config{DeviceID: "dev1"}
	if got := displayBody(nil, cfg, "", "plain text", false, nil); got != "plain text" {
		t.Fatalf("plain: %q", got)
	}
	if got := displayBody(nil, cfg, "", "AAAA", true, map[string]string{"dev1": "AAAA"}); got != "[encrypted message]" {
		t.Fatalf("encrypted no vault: %q", got)
	}
	v := cryptoeng.NewVault(filepath.Join(t.TempDir(), "vault"))
	if got := displayBody(v, cfg, "", "AAAA", true, map[string]string{"dev1": "AAAA"}); got != "[encrypted message]" {
		t.Fatalf("encrypted no keys: %q", got)
	}
}

func TestDisplayBodyDecrypts(t *testing.T) {
	sender, err := cryptoeng.GenerateDeviceKeys()
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := cryptoeng.GenerateDeviceKeys()
	if err != nil {
		t.Fatal(err)
	}
	ct, wrapped, err := cryptoeng.EncryptMessage("secret hello", sender.X25519Private, map[string]string{
		"dev-recip": recipient.X25519PublicB64(),
	})
	if err != nil {
		t.Fatal(err)
	}
	v := cryptoeng.NewVault(filepath.Join(t.TempDir(), "vault"))
	if err := v.SaveKeys(recipient); err != nil {
		t.Fatal(err)
	}
	cfg := &client.Config{DeviceID: "dev-recip"}
	if got := displayBody(v, cfg, "", ct, true, wrapped); got != "secret hello" {
		t.Fatalf("decrypted: %q", got)
	}
}
