package cryptoeng

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
)

// File encryption (ADR-0003, streamed variant): a fresh random 256-bit file
// key encrypts each chunk with AES-256-GCM. The nonce for chunk n is
// 12 bytes: 0x00000000 || uint64be(n), so nonces are unique per chunk under
// one file key as long as the counter never wraps (Seal refuses to wrap).
// Each sealed chunk is nonce || ciphertext, letting the opener verify the
// embedded counter against its expected sequence: reordered, replayed,
// dropped or duplicated chunks are rejected before decryption.
const fileKeySize = 32

// GenerateFileKey returns a fresh random 256-bit file key.
func GenerateFileKey() ([]byte, error) {
	key := make([]byte, fileKeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("cryptoeng: generate file key: %w", err)
	}
	return key, nil
}

// ChunkSealer seals a byte stream chunk-by-chunk under one file key, in
// order. It is safe for concurrent use, though callers normally seal from a
// single goroutine. The key is copied at construction.
type ChunkSealer struct {
	mu      sync.Mutex
	gcm     cipher.AEAD
	err     error
	counter uint64
}

// NewChunkSealer creates a sealer for a 32-byte file key. An invalid key
// does not panic here (the constructor has no error return); Seal reports
// the stored error instead.
func NewChunkSealer(key []byte) *ChunkSealer {
	s := &ChunkSealer{}
	if len(key) != fileKeySize {
		s.err = fmt.Errorf("cryptoeng: file key has wrong length %d, want %d", len(key), fileKeySize)
		return s
	}
	gcm, err := aesGCM(append([]byte(nil), key...))
	if err != nil {
		s.err = err
		return s
	}
	s.gcm = gcm
	return s
}

// Seal encrypts one chunk and returns nonce || ciphertext. The counter is
// incremented only on success, and Seal fails rather than ever reusing a
// nonce after counter exhaustion.
func (s *ChunkSealer) Seal(plain []byte) ([]byte, error) {
	if s == nil {
		return nil, errors.New("cryptoeng: nil ChunkSealer")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	if s.counter == math.MaxUint64 {
		return nil, errors.New("cryptoeng: chunk counter exhausted, refusing to reuse nonce")
	}
	nonce := make([]byte, gcmNonceSize) // #nosec G407 -- counter-derived nonce: 4 zero bytes || uint64be(counter), unique per chunk under a fresh per-file key and never reused (counter refuses to wrap); opener verifies the embedded counter
	binary.BigEndian.PutUint64(nonce[4:], s.counter)
	sealed := s.gcm.Seal(nil, nonce, plain, nil) // #nosec G407 -- counter-derived nonce (4 zero bytes || uint64be(counter)) unique per chunk under fresh per-file key; opener verifies embedded counter; counter refuses wrap
	out := make([]byte, 0, gcmNonceSize+len(sealed))
	out = append(out, nonce...)
	out = append(out, sealed...)
	s.counter++
	return out, nil
}

// ChunkOpener opens chunks sealed in order under one file key. It tracks
// the expected chunk counter and rejects any chunk whose embedded counter
// does not match (reorder/replay/drop), without advancing on failure so a
// correct chunk can still follow a rejected one. Safe for concurrent use.
type ChunkOpener struct {
	mu       sync.Mutex
	gcm      cipher.AEAD
	err      error
	expected uint64
}

// NewChunkOpener creates an opener for a 32-byte file key. An invalid key
// does not panic here; Open reports the stored error instead.
func NewChunkOpener(key []byte) *ChunkOpener {
	o := &ChunkOpener{}
	if len(key) != fileKeySize {
		o.err = fmt.Errorf("cryptoeng: file key has wrong length %d, want %d", len(key), fileKeySize)
		return o
	}
	gcm, err := aesGCM(append([]byte(nil), key...))
	if err != nil {
		o.err = err
		return o
	}
	o.gcm = gcm
	return o
}

// Open verifies and decrypts one sealed chunk. The embedded counter must
// equal the expected sequence number and the GCM tag must verify; on any
// failure the expected counter is left unchanged.
func (o *ChunkOpener) Open(sealed []byte) ([]byte, error) {
	if o == nil {
		return nil, errors.New("cryptoeng: nil ChunkOpener")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.err != nil {
		return nil, o.err
	}
	if len(sealed) < gcmNonceSize+gcmTagSize {
		return nil, errors.New("cryptoeng: sealed chunk too short")
	}
	nonce := sealed[:gcmNonceSize]
	if nonce[0] != 0 || nonce[1] != 0 || nonce[2] != 0 || nonce[3] != 0 {
		return nil, errors.New("cryptoeng: chunk nonce prefix is not zero")
	}
	counter := binary.BigEndian.Uint64(nonce[4:])
	if counter != o.expected {
		return nil, fmt.Errorf("cryptoeng: chunk out of sequence: got %d, want %d", counter, o.expected)
	}
	plain, err := o.gcm.Open(nil, nonce, sealed[gcmNonceSize:], nil)
	if err != nil {
		return nil, errors.New("cryptoeng: chunk authentication failed (wrong key or tampered chunk)")
	}
	// Guard the far-future wrap; unreachable in practice (2^64 chunks).
	if o.expected == math.MaxUint64 {
		o.err = errors.New("cryptoeng: chunk counter exhausted")
	} else {
		o.expected++
	}
	return plain, nil
}
