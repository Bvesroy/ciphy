package transport

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
)

// Experimental transports (ADR-0004): QUIC, Bluetooth Classic, Bluetooth LE,
// Wi-Fi Direct and VPN. None of these is production in this build: platform
// APIs / libraries for them are not bound, so every operation fails honestly
// with core.ErrUnsupported and a named reason instead of pretending to work.
// Start/Stop are successful no-ops so a Manager/Registry can hold and probe
// them, Health always reports Healthy=false, and Connect/Send always return
// an ErrUnsupported-wrapped error. The one exception is VPN direct mode,
// documented on VPNTransport below.

// Honest, specific reasons. Keep these in sync with capabilities.go.
const (
	quicReason        = "QUIC stack not bundled in this build (no QUIC library vendored); QUIC/UDP-blocked endpoint unsupported"
	bluetoothReason   = "Bluetooth Classic (BR/EDR, RFCOMM) pairing and peer discovery not implemented on this platform/build"
	bluetoothLEReason = "Bluetooth LE (GATT central/peripheral) not implemented on this platform/build; no BLE stack bound"
	wifiDirectReason  = "Wi-Fi Direct (P2P) discovery and group negotiation not implemented on this platform/build"
	vpnReason         = "no tun interface detection on this platform/build"
)

// unsupportedTransport is the shared behaviour of the purely experimental
// transports: a name, a reason, no-op lifecycle, ErrUnsupported everywhere.
type unsupportedTransport struct {
	name   string
	reason string
}

func (t unsupportedTransport) Name() string { return t.name }

func (t unsupportedTransport) Start(ctx context.Context) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return nil
}

func (t unsupportedTransport) Stop(ctx context.Context) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return nil
}

func (t unsupportedTransport) Connect(ctx context.Context, _ Endpoint) (Connection, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("%w: %s: %s", core.ErrUnsupported, t.name, t.reason)
}

func (t unsupportedTransport) Send(ctx context.Context, _ Connection, _ []byte) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return fmt.Errorf("%w: %s: %s", core.ErrUnsupported, t.name, t.reason)
}

func (t unsupportedTransport) Health(_ context.Context) HealthStatus {
	return HealthStatus{
		Healthy:   false,
		Detail:    fmt.Sprintf("%s: %s", t.name, t.reason),
		CheckedAt: time.Now().UTC(),
	}
}

// QUICTransport is the experimental QUIC transport. It is a placeholder gated
// on binding a QUIC stack (e.g. quic-go) in a future build; today it always
// reports ErrUnsupported.
type QUICTransport struct{ unsupportedTransport }

// NewQUICTransport returns an experimental QUIC transport (unsupported in
// this build; see Capabilities).
func NewQUICTransport() *QUICTransport {
	return &QUICTransport{unsupportedTransport{name: "quic", reason: quicReason}}
}

// BluetoothTransport is the experimental Bluetooth Classic transport.
type BluetoothTransport struct{ unsupportedTransport }

// NewBluetoothTransport returns an experimental Bluetooth Classic transport
// (unsupported in this build; see Capabilities).
func NewBluetoothTransport() *BluetoothTransport {
	return &BluetoothTransport{unsupportedTransport{name: "bluetooth", reason: bluetoothReason}}
}

// BluetoothLETransport is the experimental Bluetooth Low Energy transport.
type BluetoothLETransport struct{ unsupportedTransport }

// NewBluetoothLETransport returns an experimental Bluetooth LE transport
// (unsupported in this build; see Capabilities).
func NewBluetoothLETransport() *BluetoothLETransport {
	return &BluetoothLETransport{unsupportedTransport{name: "bluetooth-le", reason: bluetoothLEReason}}
}

// WiFiDirectTransport is the experimental Wi-Fi Direct (P2P) transport.
type WiFiDirectTransport struct{ unsupportedTransport }

// NewWiFiDirectTransport returns an experimental Wi-Fi Direct transport
// (unsupported in this build; see Capabilities).
func NewWiFiDirectTransport() *WiFiDirectTransport {
	return &WiFiDirectTransport{unsupportedTransport{name: "wifi-direct", reason: wifiDirectReason}}
}

var (
	_ Transport = (*QUICTransport)(nil)
	_ Transport = (*BluetoothTransport)(nil)
	_ Transport = (*BluetoothLETransport)(nil)
	_ Transport = (*WiFiDirectTransport)(nil)
	_ Transport = (*VPNTransport)(nil)
)

// VPNTransport is the experimental VPN transport.
//
// A VPN does not carry Ciphy traffic by itself: it only routes IP traffic.
// Ciphy reaches the server over the tun/tap interface that the OS or an
// external VPN client provides, so there is no socket for this transport to
// create. Accordingly this transport is detection-only: it cannot discover a
// tun interface in this build. The single supported path is explicit direct
// mode — when Endpoint.Metadata["direct"] == "1" and Endpoint.Address parses
// as an http(s) server URL, Connect delegates to https semantics
// (NewHTTPSTransport) and returns that connection, letting the OS route the
// https traffic over the tun interface. Without the direct flag (or with a
// non-URL address) Connect, Send (absent a delegated connection) and Health
// report ErrUnsupported / Healthy=false with the reason above.
type VPNTransport struct {
	mu       sync.Mutex
	delegate Transport // https transport from a successful direct Connect
	target   Endpoint
}

// NewVPNTransport returns an experimental VPN (detect-only) transport.
func NewVPNTransport() *VPNTransport { return &VPNTransport{} }

// Name returns "vpn".
func (t *VPNTransport) Name() string { return "vpn" }

// Start is a no-op: there is no tun interface for Ciphy to start.
func (t *VPNTransport) Start(ctx context.Context) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return nil
}

// Stop is a no-op: there is no tun interface for Ciphy to stop.
func (t *VPNTransport) Stop(ctx context.Context) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return nil
}

// Connect delegates to https only in direct mode (Metadata["direct"]=="1"
// and Address is a valid http(s) URL); the bearer token, if any, is taken
// from Metadata["token"]. In every other case it returns ErrUnsupported:
// no tun interface detection on this platform/build.
func (t *VPNTransport) Connect(ctx context.Context, target Endpoint) (Connection, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if target.Metadata == nil || target.Metadata["direct"] != "1" {
		return nil, fmt.Errorf("%w: vpn: %s; set Metadata[\"direct\"]=\"1\" with a direct http(s) server URL to delegate to https over the externally routed tun interface", core.ErrUnsupported, vpnReason)
	}
	u, err := url.Parse(strings.TrimSpace(target.Address))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("%w: vpn: direct endpoint %q is not a valid http(s) server URL", core.ErrUnsupported, target.Address)
	}
	httpsT := NewHTTPSTransport(target.Metadata["token"])
	conn, err := httpsT.Connect(ctx, target)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	t.delegate = httpsT
	t.target = target
	t.mu.Unlock()
	return conn, nil
}

// Send delegates to the https transport that produced the connection in
// direct mode. Without such a connection it returns ErrUnsupported.
func (t *VPNTransport) Send(ctx context.Context, conn Connection, data []byte) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	t.mu.Lock()
	delegate := t.delegate
	t.mu.Unlock()
	if delegate != nil && conn != nil {
		return delegate.Send(ctx, conn, data)
	}
	return fmt.Errorf("%w: vpn: %s; Send requires a connection established via direct https delegation (Metadata[\"direct\"]=\"1\")", core.ErrUnsupported, vpnReason)
}

// Health always reports Healthy=false: without tun detection this transport
// cannot claim a routed path exists. Direct-mode users reach the server over
// the tun interface via the delegated https transport.
func (t *VPNTransport) Health(_ context.Context) HealthStatus {
	return HealthStatus{
		Healthy:   false,
		Detail:    fmt.Sprintf("vpn: %s; VPN only routes traffic, Ciphy reaches the server over the tun interface via direct https delegation (Metadata[\"direct\"]=\"1\")", vpnReason),
		CheckedAt: time.Now().UTC(),
	}
}
