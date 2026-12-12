package cryptoeng

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
)

// Code rooms (see docs/architecture/interface-contract.md, "Code rooms"):
//
// A code room is a kind="code_room" conversation whose messages are
// encrypted under a key derived from a shared room code, rather than by
// per-device wrapped keys. The salt is public (stored on the conversation
// and fetchable by a prospective joiner); possession of the code is both
// the join credential and the decryption capability.
//
// Security limitations — read before relying on this construction:
//
//   - No forward secrecy. Anyone who ever learns the code can decrypt
//     every ciphertext ever captured from the room, past and future, and
//     can rejoin as long as the room exists. A member who leaves (or is
//     removed) but retains the code retains decryption capability over
//     captured ciphertext.
//   - The server-side verifier leaks an offline brute-force oracle. The
//     server stores hex(SHA256(saltBytes || code)) and never stores the
//     code itself, but anyone who obtains that verifier (e.g. from a
//     server/DB leak) can test guessed codes entirely offline, at SHA-256
//     speed, with no rate limiting. The Argon2id-derived encryption key
//     slows brute force against captured ciphertext, but the verifier
//     comparison itself is fast. Room codes must therefore be strong
//     passphrases (12+ characters) — never short PINs or dictionary words.
//   - Code rotation means a new room. There is no way to re-key a code
//     room under a new code while keeping its history readable: rotating
//     the code = creating a new room (new salt, new verifier, new key)
//     and re-sharing the code out of band. Old ciphertext remains
//     decryptable by anyone holding the old code.
//
// The verifier is a join proof only and is never returned to clients by
// the server; clients compute it locally from the code they were given
// and present it to POST /conversations/{id}/join-code.

// NewRoomSalt returns a fresh code-room salt: 16 crypto/rand bytes encoded
// as 32 lowercase hex characters. The salt is public — it is stored on the
// conversation and handed to prospective joiners — its only job is to make
// the derived key and the verifier unique per room.
func NewRoomSalt() (string, error) {
	salt := make([]byte, argon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("cryptoeng: generate room salt: %w", err)
	}
	return hex.EncodeToString(salt), nil
}

// decodeRoomSalt parses a hex-encoded room salt, requiring exactly 16
// bytes (argon2SaltLen). Anything else is an error.
func decodeRoomSalt(saltHex string) ([]byte, error) {
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		return nil, fmt.Errorf("cryptoeng: invalid room salt: %w", err)
	}
	if len(salt) != argon2SaltLen {
		return nil, fmt.Errorf("cryptoeng: room salt has wrong length %d, want %d bytes", len(salt), argon2SaltLen)
	}
	return salt, nil
}

// DeriveRoomKey derives the 32-byte AES-256 room key from a room code and
// its public hex salt using Argon2id with the same parameters as
// HashPassword (time=3, memory=64*1024 KiB, threads=4, 32-byte output;
// see keys.go). The derivation is deterministic: every member who enters
// the same code for the same room derives the same key. The salt must
// decode to exactly 16 bytes. The caller owns the returned key and should
// clear it when done.
func DeriveRoomKey(code, saltHex string) ([]byte, error) {
	salt, err := decodeRoomSalt(saltHex)
	if err != nil {
		return nil, err
	}
	return argon2.IDKey([]byte(code), salt, argon2Time, argon2MemoryKiB, argon2Threads, argon2KeyLen), nil
}

// RoomCodeVerifier returns the deterministic join proof for a code room:
// hex(SHA256(saltBytes || code)), as lowercase hex. This is exactly the
// value the server stores for POST /conversations/{id}/join-code; clients
// compute it locally and never send the code itself. The construction is
// deliberately per-room (salted), so the same code in two rooms yields
// different verifiers.
//
// WARNING: a leaked verifier enables offline brute force of the code at
// raw SHA-256 speed (see the package comment above) — codes must be
// strong passphrases of 12+ characters.
func RoomCodeVerifier(code, saltHex string) (string, error) {
	salt, err := decodeRoomSalt(saltHex)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(code))
	return hex.EncodeToString(h.Sum(nil)), nil
}

// EncryptWithRoomKey encrypts plaintext under a 32-byte room key derived
// by DeriveRoomKey, using AES-256-GCM (the shared aesGCM helper) with a
// fresh random 12-byte nonce per message. The result is base64
// StdEncoding of nonce||ciphertext (ciphertext includes the 16-byte GCM
// tag), matching the payload encoding used by EncryptMessage. A key that
// is not 32 bytes is an error.
func EncryptWithRoomKey(key []byte, plaintext string) (string, error) {
	if len(key) != messageKeySize {
		return "", fmt.Errorf("cryptoeng: room key has wrong length %d, want %d bytes", len(key), messageKeySize)
	}
	gcm, err := aesGCM(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcmNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("cryptoeng: generate room nonce: %w", err)
	}
	sealed := gcm.Seal(nil, nonce, []byte(plaintext), nil)
	payload := make([]byte, 0, gcmNonceSize+len(sealed))
	payload = append(payload, nonce...)
	payload = append(payload, sealed...)
	return base64.StdEncoding.EncodeToString(payload), nil
}

// DecryptWithRoomKey recovers plaintext from EncryptWithRoomKey output.
// Malformed base64, truncated input, a wrong-length key, a wrong key, or
// any tampering with the nonce or ciphertext returns a descriptive error
// and never partial plaintext; short or garbage input is an error, never
// a panic.
func DecryptWithRoomKey(key []byte, ciphertextB64 string) (string, error) {
	if len(key) != messageKeySize {
		return "", fmt.Errorf("cryptoeng: room key has wrong length %d, want %d bytes", len(key), messageKeySize)
	}
	gcm, err := aesGCM(key)
	if err != nil {
		return "", err
	}
	payload, err := base64.StdEncoding.DecodeString(ciphertextB64)
	if err != nil {
		return "", fmt.Errorf("cryptoeng: invalid room ciphertext: %w", err)
	}
	if len(payload) < gcmNonceSize+gcmTagSize {
		return "", errors.New("cryptoeng: room ciphertext too short")
	}
	plaintext, err := gcm.Open(nil, payload[:gcmNonceSize], payload[gcmNonceSize:], nil)
	if err != nil {
		return "", errors.New("cryptoeng: decrypt with room key failed (wrong key or tampered ciphertext)")
	}
	return string(plaintext), nil
}
