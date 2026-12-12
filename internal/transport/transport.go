// Package transport is Ciphy's transport abstraction, independent of the
// messaging domain. The messaging layer must never depend on a concrete
// transport; it talks to Transport/Connection only. Every implementation must
// pass the shared conformance suite (conformance_test.go).
package transport

import (
	"context"
	"time"
)

// Transport is the contract every network transport implements.
type Transport interface {
	Name() string
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
	Connect(ctx context.Context, target Endpoint) (Connection, error)
	Send(ctx context.Context, conn Connection, data []byte) error
	Health(ctx context.Context) HealthStatus
}

// Endpoint identifies a remote peer/server. Address is transport-specific
// (URL for https/wss, host:port for lan/ssh/tor, server name for relay).
type Endpoint struct {
	Address  string            `json:"address"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// Connection is one live channel to an Endpoint. Recv blocks until a frame
// arrives or the connection/context is done.
type Connection interface {
	Send(ctx context.Context, data []byte) error
	Recv(ctx context.Context) ([]byte, error)
	Close() error
	Remote() Endpoint
}

// HealthStatus is a point-in-time liveness/quality probe result.
type HealthStatus struct {
	Healthy   bool          `json:"healthy"`
	Latency   time.Duration `json:"latency"`
	Detail    string        `json:"detail,omitempty"`
	CheckedAt time.Time     `json:"checked_at"`
}

// Capability describes a transport's platform support honestly. Status is one
// of "production", "experimental", "unsupported". Unsupported transports must
// report ErrUnsupported-style failures (wrapped core.ErrUnsupported) rather
// than pretending to work; see capabilities.go / transport-matrix.md.
type Capability struct {
	Transport    string   `json:"transport"`
	Status       string   `json:"status"`
	Platforms    []string `json:"platforms,omitempty"`
	Permissions  []string `json:"permissions,omitempty"`
	Hardware     []string `json:"hardware,omitempty"`
	Dependencies []string `json:"dependencies,omitempty"`
	Limitations  []string `json:"limitations,omitempty"`
	Tested       string   `json:"tested,omitempty"` // what was actually verified
}
