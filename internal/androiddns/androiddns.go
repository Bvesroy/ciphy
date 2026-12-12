// Package androiddns provides DNS resolution that works for pure-Go
// (CGO_ENABLED=0) binaries on Android/Termux.
//
// The pure Go resolver reads /etc/resolv.conf, which does not exist on
// Android, so names fall back to a localhost resolver and MagicDNS
// (*.ts.net) fails ("lookup ... on [::1]:53: connection refused"). System
// tools (curl via bionic getaddrinfo -> netd) resolve them fine. On
// Android we therefore query the Tailscale DNS server directly
// (100.100.100.100:53, the MagicDNS resolver) via a custom dialer for
// both HTTP and WebSocket transports. On other platforms this package is
// a transparent pass-through to the standard dialer.
package androiddns

import (
	"context"
	"fmt"
	"net"
	"runtime"
)

// TailscaleDNS is the MagicDNS resolver address on a tailnet.
const TailscaleDNS = "100.100.100.100:53"

// IsAndroid reports whether this build targets Android.
func IsAndroid() bool { return runtime.GOOS == "android" }

// DialContext resolves host via the Tailscale DNS resolver when running on
// Android (any hostname, including public names — the tailnet resolver
// forwards those too), and dials directly otherwise.
func DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	if !IsAndroid() {
		return d.DialContext(ctx, network, addr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		return d.DialContext(ctx, network, addr)
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var rd net.Dialer
			return rd.DialContext(ctx, "udp", TailscaleDNS)
		},
	}
	ips, err := resolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("androiddns: lookup %s via %s: %w", host, TailscaleDNS, err)
	}
	var lastErr error
	for _, ip := range ips {
		conn, derr := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	return nil, fmt.Errorf("androiddns: dial %s: %w", addr, lastErr)
}

// Dialer returns a net.Dialer-compatible DialContext func for transports.
func Dialer() func(ctx context.Context, network, addr string) (net.Conn, error) {
	return DialContext
}

// LookupIP resolves host using the same strategy (for diagnostics/tests).
func LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	if !IsAndroid() {
		return net.DefaultResolver.LookupIP(ctx, "ip", host)
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var rd net.Dialer
			return rd.DialContext(ctx, "udp", TailscaleDNS)
		},
	}
	return resolver.LookupIP(ctx, "ip", host)
}
