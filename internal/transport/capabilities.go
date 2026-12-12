package transport

// Capability matrix (ADR-0004). Statuses: "production", "experimental",
// "unsupported". Entries are honest about what this build actually does:
// production transports are implemented, experimental ones are placeholders
// that return core.ErrUnsupported (see experimental.go), and Tested never
// claims hardware or deployed-server verification that did not happen.

// Capabilities returns a fresh copy of the capability matrix for every
// transport Ciphy knows about, including the relay https-alias.
func Capabilities() []Capability {
	return []Capability{
		{
			Transport:    "https",
			Status:       "production",
			Platforms:    []string{"linux", "darwin", "windows", "android (Termux)"},
			Permissions:  []string{"network access"},
			Hardware:     []string{"network interface"},
			Dependencies: []string{"Go standard library HTTP/TLS client"},
			Limitations: []string{
				"server must be reachable at the endpoint URL",
				"https endpoints require a valid TLS configuration; plain http endpoints are unencrypted",
			},
			Tested: "verified against the Transport interface and package conformance/unit tests; not tested on hardware or against a deployed server in this build",
		},
		{
			Transport:    "websocket",
			Status:       "production",
			Platforms:    []string{"linux", "darwin", "windows", "android (Termux)"},
			Permissions:  []string{"network access"},
			Hardware:     []string{"network interface"},
			Dependencies: []string{"github.com/gorilla/websocket"},
			Limitations: []string{
				"requires the Ciphy server WebSocket endpoint (/ws) at the endpoint URL",
			},
			Tested: "verified against the Transport interface and package conformance/unit tests; not tested on hardware or against a deployed server in this build",
		},
		{
			Transport:    "lan",
			Status:       "production",
			Platforms:    []string{"linux", "darwin", "windows", "android (Termux)"},
			Permissions:  []string{"network access"},
			Hardware:     []string{"network interface on the same local network as the server"},
			Dependencies: []string{"Go standard library HTTP client"},
			Limitations: []string{
				"the server remains authoritative for authz/sync whether reached via LAN or internet; LAN changes only the endpoint",
				"requires the server to be reachable at its LAN address",
			},
			Tested: "verified against the Transport interface and package conformance/unit tests; not tested on hardware or on a real LAN in this build",
		},
		{
			Transport:    "ssh",
			Status:       "production",
			Platforms:    []string{"linux", "darwin", "windows", "android (Termux)"},
			Permissions:  []string{"network access", "user-configured ssh client configuration/keys"},
			Hardware:     []string{"network interface"},
			Dependencies: []string{"system ssh binary on PATH (OpenSSH)"},
			Limitations: []string{
				"fails honestly if no ssh binary is present on PATH",
				"requires a reachable sshd/port-forward target as configured by the user",
			},
			Tested: "verified against the Transport interface and package conformance/unit tests; not tested on hardware in this build",
		},
		{
			Transport:    "tor",
			Status:       "production",
			Platforms:    []string{"linux", "darwin", "windows", "android (Termux)"},
			Permissions:  []string{"network access to the local Tor proxy"},
			Hardware:     []string{"network interface"},
			Dependencies: []string{"local Tor SOCKS5 proxy (default 127.0.0.1:9050)"},
			Limitations: []string{
				"a running local Tor client/proxy is required and is not bundled",
				"fails honestly when no Tor proxy answers at the configured address",
			},
			Tested: "verified against the Transport interface and package conformance/unit tests; not tested on hardware or through a live Tor network in this build",
		},
		{
			Transport:    "relay",
			Status:       "production",
			Platforms:    []string{"linux", "darwin", "windows", "android (Termux)"},
			Permissions:  []string{"network access"},
			Hardware:     []string{"network interface"},
			Dependencies: []string{"Go standard library HTTP/TLS client (same https transport, relay name)"},
			Limitations: []string{
				"alias of the https transport: same endpoint and bearer token; only the transport name (server-routed semantics) differs",
			},
			Tested: "same verification as https (alias delegates every call to the https transport); not tested on hardware in this build",
		},
		{
			Transport:    "offline",
			Status:       "production",
			Platforms:    []string{"linux", "darwin", "windows", "android (Termux)"},
			Permissions:  []string{"filesystem read/write access to the offline queue directory"},
			Hardware:     []string{"none required"},
			Dependencies: []string{"local filesystem"},
			Limitations: []string{
				"no network delivery: Send enqueues to the local outbox file and delivery happens on a later sync over a network transport",
			},
			Tested: "verified against the Transport interface and package conformance/unit tests using a local queue directory; no network or hardware required",
		},
		{
			Transport:    "vpn",
			Status:       "experimental",
			Platforms:    []string{"linux", "darwin", "windows", "android"},
			Permissions:  []string{"an externally provided tun/tap route (OS or third-party VPN client)"},
			Hardware:     []string{"tun/tap interface provided externally"},
			Dependencies: []string{"external VPN/tun routing; no tun-detection library bound in this build"},
			Limitations: []string{
				"detect-only: no tun interface detection on this platform/build",
				"a VPN only routes traffic; Ciphy reaches the server over the tun interface. Direct mode (Metadata[direct]=1 with an http(s) URL) delegates to https",
				"Connect/Send without direct delegation and Health report ErrUnsupported/Healthy=false",
			},
			Tested: "not tested on hardware; no tun/tap detection verified on any platform in this build",
		},
		{
			Transport:    "quic",
			Status:       "experimental",
			Platforms:    []string{"linux", "darwin", "windows", "android"},
			Permissions:  []string{"network access (UDP)"},
			Hardware:     []string{"network interface supporting UDP"},
			Dependencies: []string{"QUIC stack (e.g. quic-go) — not vendored in this build"},
			Limitations: []string{
				"placeholder only: Connect/Send return core.ErrUnsupported and Health reports Healthy=false in this build",
			},
			Tested: "not tested on hardware; no QUIC interoperability test performed in this build",
		},
		{
			Transport:    "bluetooth",
			Status:       "experimental",
			Platforms:    []string{"linux", "darwin", "windows", "android"},
			Permissions:  []string{"bluetooth", "location (required for discovery/scan on some platforms)"},
			Hardware:     []string{"Bluetooth adapter (Classic BR/EDR)"},
			Dependencies: []string{"OS Bluetooth stack / RFCOMM — not bound in this build"},
			Limitations: []string{
				"placeholder only: pairing, discovery and RFCOMM are not implemented; Connect/Send return core.ErrUnsupported and Health reports Healthy=false in this build",
			},
			Tested: "not tested on hardware",
		},
		{
			Transport:    "bluetooth-le",
			Status:       "experimental",
			Platforms:    []string{"linux", "darwin", "windows", "android", "ios"},
			Permissions:  []string{"bluetooth", "location (required for BLE scan on some platforms)"},
			Hardware:     []string{"Bluetooth LE adapter"},
			Dependencies: []string{"OS Bluetooth LE GATT stack — not bound in this build"},
			Limitations: []string{
				"placeholder only: GATT central/peripheral roles are not implemented; Connect/Send return core.ErrUnsupported and Health reports Healthy=false in this build",
			},
			Tested: "not tested on hardware",
		},
		{
			Transport:    "wifi-direct",
			Status:       "experimental",
			Platforms:    []string{"linux", "android", "windows"},
			Permissions:  []string{"wifi", "location (peer discovery on some platforms)"},
			Hardware:     []string{"Wi-Fi adapter supporting Wi-Fi Direct / P2P"},
			Dependencies: []string{"OS Wi-Fi P2P APIs — not bound in this build"},
			Limitations: []string{
				"placeholder only: P2P discovery and group negotiation are not implemented; Connect/Send return core.ErrUnsupported and Health reports Healthy=false in this build",
			},
			Tested: "not tested on hardware",
		},
	}
}

// CapabilityFor returns the capability entry for name, if one exists.
func CapabilityFor(name string) (Capability, bool) {
	for _, c := range Capabilities() {
		if c.Transport == name {
			return c, true
		}
	}
	return Capability{}, false
}
