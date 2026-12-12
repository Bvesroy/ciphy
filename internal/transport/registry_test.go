package transport

import (
	"context"
	"errors"
	"testing"

	"github.com/Bvesroy/ciphy/internal/core"
)

func TestRegistryBasics(t *testing.T) {
	reg := NewRegistry()
	if _, ok := reg.Get("offline"); ok {
		t.Fatal("empty registry should not have offline")
	}
	off := NewOfflineTransport(t.TempDir())
	if err := reg.Register(off); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(off); err == nil {
		t.Fatal("duplicate register should fail")
	}
	got, ok := reg.Get("offline")
	if !ok || got != Transport(off) {
		t.Fatal("Get(offline) mismatch")
	}
	if len(reg.Names()) != 1 {
		t.Fatalf("Names=%v", reg.Names())
	}
}

func TestDefaultRegistryAndCapabilities(t *testing.T) {
	reg := DefaultRegistry("tok", t.TempDir())
	for _, name := range []string{"https", "websocket", "lan", "ssh", "tor", "offline", "quic", "bluetooth", "wifi-direct", "vpn", "relay"} {
		if _, ok := reg.Get(name); !ok {
			t.Errorf("default registry missing %s", name)
		}
		c, ok := CapabilityFor(name)
		if !ok {
			t.Errorf("no capability for %s", name)
			continue
		}
		if c.Transport != name || c.Status == "" {
			t.Errorf("bad capability %+v", c)
		}
	}
	for _, c := range Capabilities() {
		if c.Status == "unsupported" {
			t.Errorf("capability %s uses bare unsupported; want experimental with reasons", c.Transport)
		}
	}
}

func TestExperimentalConnectUnsupported(t *testing.T) {
	for _, tr := range []Transport{NewQUICTransport(), NewBluetoothTransport(), NewBluetoothLETransport(), NewWiFiDirectTransport()} {
		if err := tr.Start(context.Background()); err != nil {
			t.Errorf("%s Start: %v", tr.Name(), err)
		}
		_, err := tr.Connect(context.Background(), Endpoint{Address: "peer"})
		if !errors.Is(err, core.ErrUnsupported) {
			t.Errorf("%s Connect err=%v want ErrUnsupported", tr.Name(), err)
		}
		if hs := tr.Health(context.Background()); hs.Healthy {
			t.Errorf("%s Health should be unhealthy", tr.Name())
		}
		_ = tr.Stop(context.Background())
	}
}

func TestOfflineTransportQueue(t *testing.T) {
	dir := t.TempDir()
	tr := NewOfflineTransport(dir)
	ctx := context.Background()
	if err := tr.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tr.Stop(ctx) }()
	conn, err := tr.Connect(ctx, Endpoint{Address: "local"})
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Send(ctx, []byte("hello-offline")); err != nil {
		t.Fatal(err)
	}
	if err := tr.FlushOutboxToInbox(); err != nil {
		t.Fatal(err)
	}
	got, err := conn.Recv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello-offline" {
		t.Fatalf("got %q", got)
	}
}
