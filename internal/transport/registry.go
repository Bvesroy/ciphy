package transport

import (
	"context"
	"fmt"
	"sort"
	"sync"

	"github.com/Bvesroy/ciphy/internal/core"
)

// Registry is a thread-safe name -> Transport directory. Names come from
// Transport.Name(); registering a second transport under an existing name
// is an error.
type Registry struct {
	mu     sync.RWMutex
	byName map[string]Transport
}

// NewRegistry returns an empty Registry.
func NewRegistry() *Registry {
	return &Registry{byName: make(map[string]Transport)}
}

// Register adds t under t.Name(). It fails for a nil transport, an empty
// name, or a name that is already registered.
func (r *Registry) Register(t Transport) error {
	if t == nil {
		return fmt.Errorf("%w: transport: cannot register a nil transport", core.ErrValidation)
	}
	name := t.Name()
	if name == "" {
		return fmt.Errorf("%w: transport: cannot register a transport with an empty name", core.ErrValidation)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.byName[name]; dup {
		return fmt.Errorf("%w: transport %q already registered", core.ErrConflict, name)
	}
	r.byName[name] = t
	return nil
}

// Get returns the transport registered under name, if any.
func (r *Registry) Get(name string) (Transport, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.byName[name]
	return t, ok
}

// Names returns the registered transport names, sorted.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.byName))
	for name := range r.byName {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// relayNameTransport exposes an inner transport (the https instance) under
// the alias name "relay": server-routed semantics, same endpoint and token.
// Every other call delegates unchanged to the inner transport.
type relayNameTransport struct {
	inner Transport
}

func (r relayNameTransport) Name() string { return "relay" }

func (r relayNameTransport) Start(ctx context.Context) error {
	if r.inner == nil {
		return fmt.Errorf("%w: relay: underlying https transport is nil", core.ErrUnsupported)
	}
	return r.inner.Start(ctx)
}

func (r relayNameTransport) Stop(ctx context.Context) error {
	if r.inner == nil {
		return fmt.Errorf("%w: relay: underlying https transport is nil", core.ErrUnsupported)
	}
	return r.inner.Stop(ctx)
}

func (r relayNameTransport) Connect(ctx context.Context, target Endpoint) (Connection, error) {
	if r.inner == nil {
		return nil, fmt.Errorf("%w: relay: underlying https transport is nil", core.ErrUnsupported)
	}
	return r.inner.Connect(ctx, target)
}

func (r relayNameTransport) Send(ctx context.Context, conn Connection, data []byte) error {
	if r.inner == nil {
		return fmt.Errorf("%w: relay: underlying https transport is nil", core.ErrUnsupported)
	}
	return r.inner.Send(ctx, conn, data)
}

func (r relayNameTransport) Health(ctx context.Context) HealthStatus {
	if r.inner == nil {
		return HealthStatus{Healthy: false, Detail: "relay: underlying https transport is nil"}
	}
	return r.inner.Health(ctx)
}

var _ Transport = relayNameTransport{}

// DefaultRegistry builds the standard registry: production transports
// (https, websocket, lan, ssh, tor, offline) plus relay as a name alias of
// the https instance, and the experimental transports (quic, bluetooth,
// bluetooth-le, wifi-direct, vpn). token is the bearer token for the
// https/lan transports; offlineDir is the offline queue directory.
func DefaultRegistry(token, offlineDir string) *Registry {
	r := NewRegistry()

	httpsT := NewHTTPSTransport(token)
	_ = r.Register(httpsT)
	_ = r.Register(relayNameTransport{inner: httpsT})

	_ = r.Register(NewWebSocketTransport())
	_ = r.Register(NewLANTransport(token))
	_ = r.Register(NewSSHTransport())
	_ = r.Register(NewTorTransport())
	_ = r.Register(NewOfflineTransport(offlineDir))

	_ = r.Register(NewQUICTransport())
	_ = r.Register(NewBluetoothTransport())
	_ = r.Register(NewBluetoothLETransport())
	_ = r.Register(NewWiFiDirectTransport())
	_ = r.Register(NewVPNTransport())

	return r
}
