package cryptoeng

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

const (
	testRoomCode     = "correct horse battery staple"
	testRoomSaltHex  = "000102030405060708090a0b0c0d0e0f"
	testRoomSalt2Hex = "101112131415161718191a1b1c1d1e1f"
)

// testRoomKey returns a fixed 32-byte key for encrypt/decrypt tests, so
// those tests do not each pay the Argon2id cost.
func testRoomKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	return key
}

func TestRoomSaltFormatAndUniqueness(t *testing.T) {
	s1, err := NewRoomSalt()
	if err != nil {
		t.Fatalf("NewRoomSalt: %v", err)
	}
	if len(s1) != 32 {
		t.Fatalf("salt length = %d, want 32 chars: %q", len(s1), s1)
	}
	for _, c := range s1 {
		if ('0' > c || c > '9') && ('a' > c || c > 'f') {
			t.Fatalf("salt %q contains non-lowercase-hex character %q", s1, c)
		}
	}
	raw, err := hex.DecodeString(s1)
	if err != nil {
		t.Fatalf("salt is not valid hex: %v", err)
	}
	if len(raw) != 16 {
		t.Fatalf("decoded salt length = %d, want 16 bytes", len(raw))
	}
	s2, err := NewRoomSalt()
	if err != nil {
		t.Fatalf("NewRoomSalt (second): %v", err)
	}
	if s1 == s2 {
		t.Fatalf("two generated salts are identical: %q", s1)
	}
}

func TestDeriveRoomKeyDeterministicAndSaltSensitive(t *testing.T) {
	k1, err := DeriveRoomKey(testRoomCode, testRoomSaltHex)
	if err != nil {
		t.Fatalf("DeriveRoomKey: %v", err)
	}
	if len(k1) != 32 {
		t.Fatalf("derived key length = %d, want 32", len(k1))
	}
	k2, err := DeriveRoomKey(testRoomCode, testRoomSaltHex)
	if err != nil {
		t.Fatalf("DeriveRoomKey (again): %v", err)
	}
	if !bytes.Equal(k1, k2) {
		t.Error("same code+salt derived different keys (must be deterministic)")
	}
	k3, err := DeriveRoomKey(testRoomCode, testRoomSalt2Hex)
	if err != nil {
		t.Fatalf("DeriveRoomKey (other salt): %v", err)
	}
	if bytes.Equal(k1, k3) {
		t.Error("different salt derived the same key")
	}
	// The derived key must actually drive encryption.
	ct, err := EncryptWithRoomKey(k1, "room secret")
	if err != nil {
		t.Fatalf("EncryptWithRoomKey with derived key: %v", err)
	}
	pt, err := DecryptWithRoomKey(k1, ct)
	if err != nil {
		t.Fatalf("DecryptWithRoomKey with derived key: %v", err)
	}
	if pt != "room secret" {
		t.Errorf("derived-key roundtrip = %q, want %q", pt, "room secret")
	}
	if _, err := DecryptWithRoomKey(k3, ct); err == nil {
		t.Error("key derived under a different salt decrypted the ciphertext")
	}
}

func TestDeriveRoomKeyBadSalt(t *testing.T) {
	bad := map[string]string{
		"empty":      "",
		"non-hex":    "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
		"odd length": "000102030405060708090a0b0c0d0e0",
		"too short":  "abcd",
		"15 bytes":   "000102030405060708090a0b0c0d0e",
		"17 bytes":   "000102030405060708090a0b0c0d0e0f10",
	}
	for name, salt := range bad {
		key, err := DeriveRoomKey(testRoomCode, salt)
		if err == nil {
			t.Errorf("%s: DeriveRoomKey(%q) succeeded, want error", name, salt)
		}
		if key != nil {
			t.Errorf("%s: DeriveRoomKey(%q) returned key %x on error", name, salt, key)
		}
		if _, err := RoomCodeVerifier(testRoomCode, salt); err == nil {
			t.Errorf("%s: RoomCodeVerifier(%q) succeeded, want error", name, salt)
		}
	}
}

func TestRoomCodeVerifierStableAndCodeSensitive(t *testing.T) {
	v1, err := RoomCodeVerifier(testRoomCode, testRoomSaltHex)
	if err != nil {
		t.Fatalf("RoomCodeVerifier: %v", err)
	}
	v2, err := RoomCodeVerifier(testRoomCode, testRoomSaltHex)
	if err != nil {
		t.Fatalf("RoomCodeVerifier (again): %v", err)
	}
	if v1 != v2 {
		t.Errorf("verifier not deterministic: %q != %q", v1, v2)
	}
	if len(v1) != 64 {
		t.Errorf("verifier length = %d, want 64 hex chars", len(v1))
	}
	if raw, err := hex.DecodeString(v1); err != nil || len(raw) != 32 {
		t.Errorf("verifier does not decode to 32 bytes: len=%d err=%v", len(raw), err)
	}
	// Pin the exact wire construction: hex(SHA256(saltBytes || code)).
	salt, _ := hex.DecodeString(testRoomSaltHex)
	want := sha256.Sum256(append(append([]byte{}, salt...), []byte(testRoomCode)...))
	if v1 != hex.EncodeToString(want[:]) {
		t.Errorf("verifier = %q, want hex(sha256(salt||code)) = %q", v1, hex.EncodeToString(want[:]))
	}
	wrong, err := RoomCodeVerifier("wrong code entirely", testRoomSaltHex)
	if err != nil {
		t.Fatalf("RoomCodeVerifier (wrong code): %v", err)
	}
	if wrong == v1 {
		t.Error("wrong code produced the same verifier")
	}
	otherSalt, err := RoomCodeVerifier(testRoomCode, testRoomSalt2Hex)
	if err != nil {
		t.Fatalf("RoomCodeVerifier (other salt): %v", err)
	}
	if otherSalt == v1 {
		t.Error("different salt produced the same verifier")
	}
}

func TestEncryptDecryptWithRoomKeyRoundTrip(t *testing.T) {
	key := testRoomKey()
	plaintexts := []string{
		"",
		"hello",
		"héllo 🔐 こんにちは — ünïcødé",
		"line one\nline two\ttabbed",
	}
	for _, pt := range plaintexts {
		ct, err := EncryptWithRoomKey(key, pt)
		if err != nil {
			t.Fatalf("EncryptWithRoomKey(%q): %v", pt, err)
		}
		if ct == pt {
			t.Errorf("ciphertext equals plaintext for %q", pt)
		}
		raw, err := base64.StdEncoding.DecodeString(ct)
		if err != nil {
			t.Fatalf("ciphertext is not StdEncoding base64: %v", err)
		}
		// layout: nonce(12) || ciphertext || tag(16)
		if want := 12 + len(pt) + 16; len(raw) != want {
			t.Errorf("decoded payload length = %d, want %d (nonce+pt+tag)", len(raw), want)
		}
		got, err := DecryptWithRoomKey(key, ct)
		if err != nil {
			t.Fatalf("DecryptWithRoomKey(%q): %v", pt, err)
		}
		if got != pt {
			t.Errorf("roundtrip = %q, want %q", got, pt)
		}
	}
	// Random nonce: encrypting the same plaintext twice must differ.
	c1, err := EncryptWithRoomKey(key, "same")
	if err != nil {
		t.Fatalf("EncryptWithRoomKey: %v", err)
	}
	c2, err := EncryptWithRoomKey(key, "same")
	if err != nil {
		t.Fatalf("EncryptWithRoomKey (again): %v", err)
	}
	if c1 == c2 {
		t.Error("two encryptions of the same plaintext are identical (nonce reuse?)")
	}
}

func TestEncryptDecryptWithRoomKeyWrongKeyLengths(t *testing.T) {
	badKeys := map[string][]byte{
		"nil":     nil,
		"empty":   {},
		"16 byte": make([]byte, 16),
		"31 byte": make([]byte, 31),
		"33 byte": make([]byte, 33),
	}
	for name, bad := range badKeys {
		if _, err := EncryptWithRoomKey(bad, "x"); err == nil {
			t.Errorf("%s key: EncryptWithRoomKey succeeded, want error", name)
		}
		if _, err := DecryptWithRoomKey(bad, "AAAA"); err == nil {
			t.Errorf("%s key: DecryptWithRoomKey succeeded, want error", name)
		}
	}
}

func TestDecryptWithRoomKeyWrongKeyAndTamper(t *testing.T) {
	key := testRoomKey()
	ct, err := EncryptWithRoomKey(key, "tamper-evident payload")
	if err != nil {
		t.Fatalf("EncryptWithRoomKey: %v", err)
	}
	wrong := testRoomKey()
	wrong[0] ^= 0xff
	if _, err := DecryptWithRoomKey(wrong, ct); err == nil {
		t.Error("wrong key decrypted the ciphertext")
	}
	raw, err := base64.StdEncoding.DecodeString(ct)
	if err != nil {
		t.Fatalf("decode own ciphertext: %v", err)
	}
	// Flip a bit in the tag/ciphertext tail.
	tampered := append([]byte{}, raw...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := DecryptWithRoomKey(key, base64.StdEncoding.EncodeToString(tampered)); err == nil {
		t.Error("ciphertext with flipped tag bit decrypted successfully")
	}
	// Flip a bit in the nonce.
	tampered = append([]byte{}, raw...)
	tampered[0] ^= 0x01
	if _, err := DecryptWithRoomKey(key, base64.StdEncoding.EncodeToString(tampered)); err == nil {
		t.Error("ciphertext with flipped nonce bit decrypted successfully")
	}
}

func TestDecryptWithRoomKeyShortAndGarbage(t *testing.T) {
	key := testRoomKey()
	inputs := map[string]string{
		"empty":           "",
		"garbage":         "!!!not-base64!!!",
		"truncated b64":   "AA",
		"3 bytes":         base64.StdEncoding.EncodeToString([]byte{1, 2, 3}),
		"11 bytes":        base64.StdEncoding.EncodeToString(make([]byte, 11)),
		"nonce only":      base64.StdEncoding.EncodeToString(make([]byte, 12)),
		"nonce+tag short": base64.StdEncoding.EncodeToString(make([]byte, 27)),
	}
	for name, in := range inputs {
		// Must return an error, never panic on short input.
		if _, err := DecryptWithRoomKey(key, in); err == nil {
			t.Errorf("%s: DecryptWithRoomKey(%q) succeeded, want error", name, in)
		}
	}
}
