package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/Bvesroy/ciphy/internal/core"
)

func TestOutboxEnqueueFlushOnce(t *testing.T) {
	// Fake server that accepts SendMessage posts and records client_msg_ids.
	var ids []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m core.Message
		_ = json.NewDecoder(r.Body).Decode(&m)
		ids = append(ids, m.ClientMsgID)
		w.Header().Set("Content-Type", "application/json")
		m.ID = core.MessageID("srv-" + m.ClientMsgID)
		m.Seq = int64(len(ids))
		_ = json.NewEncoder(w).Encode(m)
	}))
	defer srv.Close()

	ob, err := LoadOutbox(filepath.Join(t.TempDir(), "outbox.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ob.Enqueue(core.Message{ConversationID: "c1", Body: "one"}); err != nil {
		t.Fatal(err)
	}
	if err := ob.Enqueue(core.Message{ConversationID: "c1", Body: "two", ClientMsgID: "fixed-2"}); err != nil {
		t.Fatal(err)
	}
	if ob.Len() != 2 {
		t.Fatalf("Len=%d want 2", ob.Len())
	}
	// Reload from disk (crash recovery).
	ob2, err := LoadOutbox(ob.path)
	if err != nil {
		t.Fatal(err)
	}
	if ob2.Len() != 2 {
		t.Fatalf("reloaded Len=%d want 2", ob2.Len())
	}
	c := New(Config{ServerURL: srv.URL})
	if err := ob2.Flush(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if ob2.Len() != 0 || len(ids) != 2 || ids[1] != "fixed-2" {
		t.Fatalf("after flush len=%d ids=%v", ob2.Len(), ids)
	}
	// Second flush is a no-op (no redelivery).
	if err := ob2.Flush(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 {
		t.Fatalf("redelivered: %v", ids)
	}
}

func TestConfigSaveLoadRoundtrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	cfg := &Config{ServerURL: "http://example.test", Token: "tok123", Username: "alice", UserID: "u1", DeviceID: "d1"}
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.ServerURL != cfg.ServerURL || got.Token != cfg.Token || got.UserID != cfg.UserID {
		t.Fatalf("roundtrip mismatch: %+v", got)
	}
}
