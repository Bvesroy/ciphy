package transport

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/Bvesroy/ciphy/internal/core"
)

// LANTransport reaches the server over plain HTTP on a trusted local network.
//
// Capability note: the server remains authoritative for authentication,
// authorization, and sync whether it is reached via LAN or internet; the LAN
// transport only changes the endpoint. It does not add peer-to-peer mode,
// weaken server checks, or change what the server trusts — it merely permits
// plaintext HTTP to LAN addresses (which the HTTPS transport would otherwise
// refuse) so a server on the local network can be reached without TLS.
//
// Plain HTTP is allowed only to LAN addresses: 10/8, 172.16/12, 192.168/16,
// 127/8 (loopback), and 100.64/10 (CGNAT / Tailscale tailnet), plus IPv6
// loopback/ULA/link-local equivalents and unambiguous local names
// ("localhost", "*.local", "*.ts.net", single-label hosts). Plain HTTP to any
// other (public) address is refused unless the caller explicitly sets
// Endpoint.Metadata["allow_insecure"]="1".
type LANTransport struct {
	*HTTPSTransport
}

var _ Transport = (*LANTransport)(nil)

// NewLANTransport returns a LAN transport delegating to a new HTTPS transport
// carrying token.
func NewLANTransport(token string) *LANTransport {
	return &LANTransport{HTTPSTransport: NewHTTPSTransport(token)}
}

// Name returns "lan".
func (t *LANTransport) Name() string { return "lan" }

// Start delegates to the embedded HTTPS transport.
func (t *LANTransport) Start(ctx context.Context) error {
	if t == nil || t.HTTPSTransport == nil {
		return fmt.Errorf("lan: transport not initialized: %w", core.ErrUnsupported)
	}
	return t.HTTPSTransport.Start(ctx)
}

// Stop delegates to the embedded HTTPS transport.
func (t *LANTransport) Stop(ctx context.Context) error {
	if t == nil || t.HTTPSTransport == nil {
		return fmt.Errorf("lan: transport not initialized: %w", core.ErrUnsupported)
	}
	return t.HTTPSTransport.Stop(ctx)
}

// Send delegates to the embedded HTTPS transport.
func (t *LANTransport) Send(ctx context.Context, conn Connection, data []byte) error {
	if t == nil || t.HTTPSTransport == nil {
		return fmt.Errorf("lan: transport not initialized: %w", core.ErrUnsupported)
	}
	return t.HTTPSTransport.Send(ctx, conn, data)
}

// Health delegates to the embedded HTTPS transport.
func (t *LANTransport) Health(ctx context.Context) HealthStatus {
	if t == nil || t.HTTPSTransport == nil {
		return HealthStatus{
			Healthy:   false,
			Detail:    "lan: transport not initialized",
			CheckedAt: time.Now(),
		}
	}
	return t.HTTPSTransport.Health(ctx)
}

// Connect delegates to the embedded HTTPS transport. For a plaintext http://
// endpoint on a LAN address it first forces Metadata["allow_insecure"]="1" on
// a copy of the endpoint (the caller's Endpoint is never mutated). Plaintext
// HTTP to a public address is refused unless the caller already set
// allow_insecure=1. Non-HTTP endpoints (https, wss, ...) pass through
// unchanged.
func (t *LANTransport) Connect(ctx context.Context, target Endpoint) (Connection, error) {
	if t == nil || t.HTTPSTransport == nil {
		return nil, fmt.Errorf("lan: transport not initialized: %w", core.ErrUnsupported)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ep := lanCloneEndpoint(target)

	scheme, host, err := lanSchemeAndHost(ep.Address)
	if err != nil {
		return nil, err
	}

	// Only plaintext HTTP needs the LAN gate; https/wss/etc. are unaffected.
	if !strings.EqualFold(scheme, "http") {
		return t.HTTPSTransport.Connect(ctx, ep)
	}
	if lanAllowInsecure(ep) {
		return t.HTTPSTransport.Connect(ctx, ep)
	}
	if !lanIsLANHost(ctx, host) {
		return nil, fmt.Errorf(
			"lan: refusing plaintext http to non-LAN address %q (set Metadata allow_insecure=1 to override): %w",
			host, core.ErrForbidden)
	}
	if ep.Metadata == nil {
		ep.Metadata = make(map[string]string, 1)
	}
	ep.Metadata["allow_insecure"] = "1"
	return t.HTTPSTransport.Connect(ctx, ep)
}

// lanCloneEndpoint returns a copy of ep with an independent Metadata map.
func lanCloneEndpoint(ep Endpoint) Endpoint {
	out := Endpoint{Address: ep.Address}
	if ep.Metadata != nil {
		out.Metadata = make(map[string]string, len(ep.Metadata))
		for k, v := range ep.Metadata {
			out.Metadata[k] = v
		}
	}
	return out
}

// lanAllowInsecure reports whether the caller explicitly opted into plaintext.
// Only the exact value "1" counts, matching the embedded HTTPS transport.
func lanAllowInsecure(ep Endpoint) bool {
	return strings.TrimSpace(ep.Metadata["allow_insecure"]) == "1"
}

// lanSchemeAndHost extracts the scheme and hostname from an endpoint address.
// Addresses without a scheme (bare host[:port][/path]) are treated as implicit
// http, matching the host:port form documented for LAN endpoints.
func lanSchemeAndHost(address string) (scheme, host string, err error) {
	address = strings.TrimSpace(address)
	if address == "" {
		return "", "", fmt.Errorf("lan: empty endpoint address: %w", core.ErrValidation)
	}
	if strings.Contains(address, "://") {
		u, perr := url.Parse(address)
		if perr != nil {
			return "", "", fmt.Errorf("lan: invalid endpoint address %q: %w: %w",
				address, perr, core.ErrValidation)
		}
		host = u.Hostname()
		scheme = u.Scheme
	} else {
		scheme = "http"
		h := address
		if i := strings.IndexByte(h, '/'); i >= 0 {
			h = h[:i]
		}
		if hh, _, serr := net.SplitHostPort(h); serr == nil {
			host = hh
		} else {
			// No port (or a bare IPv6 literal): use the whole authority as host.
			host = strings.Trim(h, "[]")
		}
	}
	if strings.TrimSpace(host) == "" {
		return "", "", fmt.Errorf("lan: endpoint address %q has no host: %w",
			address, core.ErrValidation)
	}
	return scheme, host, nil
}

// lanIsLANHost reports whether host denotes a LAN/tailnet address. IP literals
// are matched against the private/loopback/CGNAT ranges; well-known local
// names are accepted directly; other names are resolved and accepted only if
// every resolved address is in a LAN range. Unresolvable or public names are
// not LAN.
func lanIsLANHost(ctx context.Context, host string) bool {
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	lower := strings.ToLower(strings.TrimSuffix(host, "."))

	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return lanIsLANAddr(addr)
	}
	// Unambiguous local naming scopes (no DNS lookup needed).
	if lower == "home.arpa" ||
		strings.HasSuffix(lower, ".local") ||
		strings.HasSuffix(lower, ".home.arpa") ||
		strings.HasSuffix(lower, ".ts.net") ||
		strings.HasSuffix(lower, ".tailnet") ||
		strings.HasSuffix(lower, ".internal") {
		return true
	}
	// Single-label names (e.g. "nas", "raspberrypi") cannot be public FQDNs;
	// they only resolve via local name resolution.
	if !strings.Contains(lower, ".") {
		return true
	}

	// Fall back to DNS: LAN only if every answer is a LAN address. Bounded so a
	// slow/missing resolver cannot hang Connect.
	lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(lookupCtx, "tcp", host)
	if err != nil || len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok || !lanIsLANAddr(addr) {
			return false
		}
	}
	return true
}

// lanIsLANAddr reports whether addr is in 10/8, 172.16/12, 192.168/16, 127/8,
// or 100.64/10 (tailnet/CGNAT), or is an IPv6 loopback/ULA/link-local address.
func lanIsLANAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsPrivate() {
		return true
	}
	for _, cidr := range []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"100.64.0.0/10",
	} {
		prefix := netip.MustParsePrefix(cidr)
		if addr.Is4() && prefix.Contains(addr) {
			return true
		}
	}
	return false
}
