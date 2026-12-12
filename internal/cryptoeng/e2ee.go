package cryptoeng

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
)

// ADR-0003 E2EE construction (per-message wrapped keys):
//
//   - A fresh random 256-bit message key encrypts the payload with
//     AES-256-GCM under a random 12-byte nonce; the payload encoding is
//     base64(nonce || ciphertext).
//   - The message key is wrapped separately for every recipient device:
//     shared  = X25519(senderPrivate, recipientPublic)
//     wrapKey = HKDF-SHA256(shared, salt=nil, info="ciphy-wrap-v1", 32)
//     wrapped = AES-256-GCM(wrapKey) under a random 12-byte nonce.
//
// Wrapped-key encoding: base64(senderPublic[32] || wrapNonce[12] || ct).
// The sender's public key is embedded because DecryptMessage is not given
// it as a parameter; by ECDH symmetry the recipient recomputes the same
// shared secret as X25519(recipientPrivate, senderPublic). The sender
// public key is already public (registered at login/register), so embedding
// it leaks nothing, and the server still sees only ciphertext. Note there
// is no forward secrecy for static ECDH (ADR-0003 limitation).
const wrapInfoV1 = "ciphy-wrap-v1"

const (
	messageKeySize = 32
	gcmNonceSize   = 12
	gcmTagSize     = 16
	// wrapped entry: senderPub(32) || nonce(12) || GCM(key)(32+tag)
	wrappedEntrySize = x25519KeySize + gcmNonceSize + messageKeySize + gcmTagSize
)

// EncryptMessage encrypts plaintext for the given recipient devices — a map
// of deviceID to base64 X25519 public key — under a fresh random message
// key, returning base64(nonce||ciphertext) and one wrapped message key per
// recipient device. senderPrivX25519 is the raw 32-byte sender private key.
// Any malformed key or empty recipient set is an error and nothing is
// returned.
func EncryptMessage(plaintext string, senderPrivX25519 []byte, recipients map[string]string) (string, map[string]string, error) {
	if len(recipients) == 0 {
		return "", nil, errors.New("cryptoeng: no recipients")
	}
	senderPriv, err := x25519PrivateKey(senderPrivX25519)
	if err != nil {
		return "", nil, err
	}
	senderPub := senderPriv.PublicKey().Bytes()

	msgKey := make([]byte, messageKeySize)
	if _, err := rand.Read(msgKey); err != nil {
		return "", nil, fmt.Errorf("cryptoeng: generate message key: %w", err)
	}
	defer clear(msgKey)

	gcm, err := aesGCM(msgKey)
	if err != nil {
		return "", nil, err
	}
	payloadNonce := make([]byte, gcmNonceSize)
	if _, err := rand.Read(payloadNonce); err != nil {
		return "", nil, fmt.Errorf("cryptoeng: generate payload nonce: %w", err)
	}
	sealed := gcm.Seal(nil, payloadNonce, []byte(plaintext), nil)
	payload := make([]byte, 0, gcmNonceSize+len(sealed))
	payload = append(payload, payloadNonce...)
	payload = append(payload, sealed...)
	ciphertextB64 := base64.StdEncoding.EncodeToString(payload)

	wrapped := make(map[string]string, len(recipients))
	for deviceID, pubB64 := range recipients {
		if deviceID == "" {
			return "", nil, errors.New("cryptoeng: empty recipient device ID")
		}
		recipPubBytes, err := DecodePub(pubB64)
		if err != nil {
			return "", nil, fmt.Errorf("cryptoeng: recipient %q: %w", deviceID, err)
		}
		recipPub, err := ecdh.X25519().NewPublicKey(recipPubBytes)
		if err != nil {
			return "", nil, fmt.Errorf("cryptoeng: recipient %q: invalid X25519 public key: %w", deviceID, err)
		}
		shared, err := senderPriv.ECDH(recipPub)
		if err != nil {
			return "", nil, fmt.Errorf("cryptoeng: recipient %q: ECDH failed: %w", deviceID, err)
		}
		if isAllZero(shared) {
			clear(shared)
			return "", nil, fmt.Errorf("cryptoeng: recipient %q: invalid ECDH shared secret", deviceID)
		}
		wrapKey, err := hkdf.Key(sha256.New, shared, nil, wrapInfoV1, 32)
		clear(shared)
		if err != nil {
			return "", nil, fmt.Errorf("cryptoeng: recipient %q: HKDF failed: %w", deviceID, err)
		}
		wrapGCM, err := aesGCM(wrapKey)
		if err != nil {
			clear(wrapKey)
			return "", nil, err
		}
		wrapNonce := make([]byte, gcmNonceSize)
		if _, err := rand.Read(wrapNonce); err != nil {
			clear(wrapKey)
			return "", nil, fmt.Errorf("cryptoeng: generate wrap nonce: %w", err)
		}
		wrappedCT := wrapGCM.Seal(nil, wrapNonce, msgKey, nil)
		clear(wrapKey)
		entry := make([]byte, 0, wrappedEntrySize)
		entry = append(entry, senderPub...)
		entry = append(entry, wrapNonce...)
		entry = append(entry, wrappedCT...)
		wrapped[deviceID] = base64.StdEncoding.EncodeToString(entry)
	}
	return ciphertextB64, wrapped, nil
}

// DecryptMessage recovers plaintext from EncryptMessage output. It looks up
// wrapped[myDeviceID], unwraps the per-message key using
// HKDF-SHA256(X25519(myPriv, senderPub), "ciphy-wrap-v1"), then opens the
// payload. A wrong device, wrong private key, or any tampering with either
// the ciphertext or the wrapped key fails authentication and returns an
// error (never partial plaintext).
func DecryptMessage(ciphertextB64 string, wrapped map[string]string, myPrivX25519 []byte, myDeviceID string) (string, error) {
	if myDeviceID == "" {
		return "", errors.New("cryptoeng: empty device ID")
	}
	myPriv, err := x25519PrivateKey(myPrivX25519)
	if err != nil {
		return "", err
	}
	entryB64, ok := wrapped[myDeviceID]
	if !ok || entryB64 == "" {
		return "", errors.New("cryptoeng: no wrapped key for this device")
	}
	entry, err := decodeBase64(entryB64)
	if err != nil {
		return "", fmt.Errorf("cryptoeng: invalid wrapped key: %w", err)
	}
	if len(entry) != wrappedEntrySize {
		return "", errors.New("cryptoeng: malformed wrapped key")
	}
	senderPubBytes := entry[:x25519KeySize]
	wrapNonce := entry[x25519KeySize : x25519KeySize+gcmNonceSize]
	wrappedCT := entry[x25519KeySize+gcmNonceSize:]

	senderPub, err := ecdh.X25519().NewPublicKey(senderPubBytes)
	if err != nil {
		return "", fmt.Errorf("cryptoeng: invalid sender public key in wrapped entry: %w", err)
	}
	shared, err := myPriv.ECDH(senderPub)
	if err != nil {
		return "", fmt.Errorf("cryptoeng: ECDH failed: %w", err)
	}
	if isAllZero(shared) {
		clear(shared)
		return "", errors.New("cryptoeng: invalid ECDH shared secret")
	}
	wrapKey, err := hkdf.Key(sha256.New, shared, nil, wrapInfoV1, 32)
	clear(shared)
	if err != nil {
		return "", fmt.Errorf("cryptoeng: HKDF failed: %w", err)
	}
	defer clear(wrapKey)
	wrapGCM, err := aesGCM(wrapKey)
	if err != nil {
		return "", err
	}
	msgKey, err := wrapGCM.Open(nil, wrapNonce, wrappedCT, nil)
	if err != nil {
		return "", errors.New("cryptoeng: unwrap failed (wrong key or tampered wrapped key)")
	}
	if len(msgKey) != messageKeySize {
		clear(msgKey)
		return "", errors.New("cryptoeng: unwrapped key has wrong length")
	}
	defer clear(msgKey)

	payload, err := decodeBase64(ciphertextB64)
	if err != nil {
		return "", fmt.Errorf("cryptoeng: invalid ciphertext: %w", err)
	}
	if len(payload) < gcmNonceSize+gcmTagSize {
		return "", errors.New("cryptoeng: ciphertext too short")
	}
	gcm, err := aesGCM(msgKey)
	if err != nil {
		return "", err
	}
	plaintext, err := gcm.Open(nil, payload[:gcmNonceSize], payload[gcmNonceSize:], nil)
	if err != nil {
		return "", errors.New("cryptoeng: decrypt failed (tampered ciphertext)")
	}
	return string(plaintext), nil
}

// aesGCM builds an AES-256-GCM AEAD for a 32-byte key.
func aesGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("cryptoeng: AES-256 key has wrong length %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("cryptoeng: AES init failed: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("cryptoeng: GCM init failed: %w", err)
	}
	return gcm, nil
}

// isAllZero reports whether b is all zero bytes (e.g. a low-order X25519
// shared secret, which must never be used as key material).
func isAllZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}
