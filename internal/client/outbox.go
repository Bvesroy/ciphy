// Offline outbox (client side): durable FIFO queue of messages composed
// while the server is unreachable. Flush sends in order via Client.SendMessage
// (server-side idempotency on client_msg_id makes retries safe) and removes
// each entry only after the server acknowledges it.
package client

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/Bvesroy/ciphy/internal/core"
)

// Outbox is a persisted FIFO of pending messages. Safe for concurrent use.
type Outbox struct {
	mu      sync.Mutex
	path    string
	pending []core.Message
}

// LoadOutbox opens (or creates lazily) the outbox at path. A missing file is
// an empty outbox, not an error.
func LoadOutbox(path string) (*Outbox, error) {
	o := &Outbox{path: path}
	data, err := os.ReadFile(path) // #nosec G304 -- user's own local config/cache/download path (operator-specified)
	if err != nil {
		if os.IsNotExist(err) {
			return o, nil
		}
		return nil, fmt.Errorf("ciphy: read outbox: %w", err)
	}
	if len(data) == 0 {
		return o, nil
	}
	if err := json.Unmarshal(data, &o.pending); err != nil {
		return nil, fmt.Errorf("ciphy: parse outbox %s: %w", path, err)
	}
	return o, nil
}

func (o *Outbox) persistLocked() error {
	data, err := json.Marshal(o.pending)
	if err != nil {
		return err
	}
	if dir := filepath.Dir(o.path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	tmp := o.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, o.path)
}

// Enqueue appends m to the queue, assigning ClientMsgID when empty so the
// eventual send is idempotent even across crashes.
func (o *Outbox) Enqueue(m core.Message) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if m.ClientMsgID == "" {
		m.ClientMsgID = core.NewID()
	}
	o.pending = append(o.pending, m)
	return o.persistLocked()
}

// Pending returns a copy of the queued messages in FIFO order.
func (o *Outbox) Pending() []core.Message {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]core.Message, len(o.pending))
	copy(out, o.pending)
	return out
}

// Len returns the number of queued messages.
func (o *Outbox) Len() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.pending)
}

// Flush sends queued messages in order and removes each after success. It
// stops at the first failure, leaving the remainder queued (order preserved).
func (o *Outbox) Flush(ctx context.Context, c *Client) error {
	for {
		o.mu.Lock()
		if len(o.pending) == 0 {
			o.mu.Unlock()
			return nil
		}
		head := o.pending[0]
		o.mu.Unlock()

		if _, err := c.SendMessage(ctx, head); err != nil {
			return fmt.Errorf("ciphy: outbox flush: %w", err)
		}
		o.mu.Lock()
		// Remove the head only if it is still the head (concurrent Enqueue
		// only appends, so identity check on ClientMsgID+ID is enough).
		if len(o.pending) > 0 && o.pending[0].ClientMsgID == head.ClientMsgID {
			o.pending = o.pending[1:]
		}
		err := o.persistLocked()
		o.mu.Unlock()
		if err != nil {
			return fmt.Errorf("ciphy: outbox persist after send: %w", err)
		}
	}
}
