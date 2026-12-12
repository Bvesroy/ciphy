package cryptoeng

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func mustKeys(t *testing.T) *DeviceKeys {
	t.Helper()
	k, err := GenerateDeviceKeys()
	if err != nil {
		t.Fatalf("GenerateDeviceKeys: %v", err)
	}
	return k
}

func TestGenerateDeviceKeysAndPubEncoding(t *testing.T) {
	k := mustKeys(t)
	if len(k.X25519Private) != 32 || len(k.X25519Public) != 32 ||
		len(k.Ed25519Private) != 64 || len(k.Ed25519Public) != 32 {
		t.Fatalf("unexpected key lengths: xpriv=%d xpub=%d edpriv=%d edpub=%d",
			len(k.X25519Private), len(k.X25519Public), len(k.Ed25519Private), len(k.Ed25519Public))
	}
	if _, err := DecodePub(k.X25519PublicB64()); err != nil {
		t.Errorf("X25519PublicB64 does not decode: %v", err)
	}
	if got := EncodePub(k.Ed25519Public); got != k.Ed25519PublicB64() {
		t.Errorf("Ed25519PublicB64 mismatch")
	}
	if _, err := DecodePub("not base64!!"); err == nil {
		t.Error("DecodePub accepted garbage")
	}
	short := base64.StdEncoding.EncodeToString([]byte{1, 2, 3})
	if _, err := DecodePub(short); err == nil {
		t.Error("DecodePub accepted short key")
	}
	// Sign/verify.
	msg := []byte("hello ciphy")
	sig := SignMessage(k.Ed25519Private, msg)
	if sig == "" {
		t.Fatal("SignMessage returned empty signature")
	}
	if !VerifyMessage(k.Ed25519PublicB64(), msg, sig) {
		t.Error("VerifyMessage rejected valid signature")
	}
	if VerifyMessage(k.Ed25519PublicB64(), []byte("other"), sig) {
		t.Error("VerifyMessage accepted signature for different message")
	}
	other := mustKeys(t)
	if VerifyMessage(other.Ed25519PublicB64(), msg, sig) {
		t.Error("VerifyMessage accepted signature under wrong key")
	}
	if SignMessage([]byte{1}, msg) != "" {
		t.Error("SignMessage with bad key should return empty, not panic")
	}
}

func TestMessageRoundtripDM(t *testing.T) {
	alice := mustKeys(t)
	bob := mustKeys(t)
	ct, wrapped, err := EncryptMessage("meet at noon", alice.X25519Private, map[string]string{
		"bob-dev": bob.X25519PublicB64(),
	})
	if err != nil {
		t.Fatalf("EncryptMessage: %v", err)
	}
	if ct == "" || len(wrapped) != 1 {
		t.Fatalf("empty ciphertext or wrapped map")
	}
	pt, err := DecryptMessage(ct, wrapped, bob.X25519Private, "bob-dev")
	if err != nil {
		t.Fatalf("DecryptMessage: %v", err)
	}
	if pt != "meet at noon" {
		t.Errorf("roundtrip = %q, want %q", pt, "meet at noon")
	}
}

func TestMessageMultiRecipient(t *testing.T) {
	sender := mustKeys(t)
	devices := map[string]*DeviceKeys{
		"dev-a": mustKeys(t),
		"dev-b": mustKeys(t),
		"dev-c": mustKeys(t),
	}
	recips := map[string]string{}
	for id, k := range devices {
		recips[id] = k.X25519PublicB64()
	}
	ct, wrapped, err := EncryptMessage("group secret", sender.X25519Private, recips)
	if err != nil {
		t.Fatalf("EncryptMessage: %v", err)
	}
	if len(wrapped) != 3 {
		t.Fatalf("wrapped entries = %d, want 3", len(wrapped))
	}
	for id, k := range devices {
		pt, err := DecryptMessage(ct, wrapped, k.X25519Private, id)
		if err != nil {
			t.Errorf("device %s decrypt: %v", id, err)
			continue
		}
		if pt != "group secret" {
			t.Errorf("device %s roundtrip = %q", id, pt)
		}
	}
}

func TestMessageWrongRecipientFails(t *testing.T) {
	alice := mustKeys(t)
	bob := mustKeys(t)
	carol := mustKeys(t)
	ct, wrapped, err := EncryptMessage("for bob only", alice.X25519Private, map[string]string{
		"bob-dev": bob.X25519PublicB64(),
	})
	if err != nil {
		t.Fatalf("EncryptMessage: %v", err)
	}
	// Carol claiming bob's device slot with her own private key.
	if _, err := DecryptMessage(ct, wrapped, carol.X25519Private, "bob-dev"); err == nil {
		t.Error("wrong private key decrypted successfully")
	}
	// Carol under her own (unwrapped) device ID.
	if _, err := DecryptMessage(ct, wrapped, carol.X25519Private, "carol-dev"); err == nil {
		t.Error("unwrapped device decrypted successfully")
	}
	// Encrypt-side validation.
	if _, _, err := EncryptMessage("x", alice.X25519Private, nil); err == nil {
		t.Error("empty recipients accepted")
	}
	if _, _, err := EncryptMessage("x", []byte{1}, map[string]string{"d": bob.X25519PublicB64()}); err == nil {
		t.Error("bad sender private key accepted")
	}
	if _, _, err := EncryptMessage("x", alice.X25519Private, map[string]string{"d": "%%%"}); err == nil {
		t.Error("bad recipient public key accepted")
	}
}

func TestMessageTamperFails(t *testing.T) {
	alice := mustKeys(t)
	bob := mustKeys(t)
	ct, wrapped, err := EncryptMessage("integrity matters", alice.X25519Private, map[string]string{
		"bob-dev": bob.X25519PublicB64(),
	})
	if err != nil {
		t.Fatalf("EncryptMessage: %v", err)
	}
	// Tamper with the payload ciphertext.
	raw, _ := base64.StdEncoding.DecodeString(ct)
	raw[len(raw)-1] ^= 0xff
	tampered := base64.StdEncoding.EncodeToString(raw)
	if _, err := DecryptMessage(tampered, wrapped, bob.X25519Private, "bob-dev"); err == nil {
		t.Error("tampered ciphertext decrypted successfully")
	}
	// Tamper with the wrapped message key.
	wraw, _ := base64.StdEncoding.DecodeString(wrapped["bob-dev"])
	wraw[len(wraw)-1] ^= 0xff
	badWrapped := map[string]string{"bob-dev": base64.StdEncoding.EncodeToString(wraw)}
	if _, err := DecryptMessage(ct, badWrapped, bob.X25519Private, "bob-dev"); err == nil {
		t.Error("tampered wrapped key decrypted successfully")
	}
	// A second encryption of the same plaintext differs (fresh key/nonces).
	ct2, _, err := EncryptMessage("integrity matters", alice.X25519Private, map[string]string{
		"bob-dev": bob.X25519PublicB64(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if ct2 == ct {
		t.Error("ciphertexts identical across encryptions; randomness missing")
	}
}

func TestFileChunkRoundtripAndReorder(t *testing.T) {
	key, err := GenerateFileKey()
	if err != nil {
		t.Fatalf("GenerateFileKey: %v", err)
	}
	if len(key) != 32 {
		t.Fatalf("file key length %d, want 32", len(key))
	}
	chunks := [][]byte{[]byte("first chunk"), {}, bytes.Repeat([]byte("x"), 4096)}
	sealer := NewChunkSealer(key)
	sealed := make([][]byte, len(chunks))
	for i, c := range chunks {
		s, err := sealer.Seal(c)
		if err != nil {
			t.Fatalf("Seal %d: %v", i, err)
		}
		sealed[i] = s
	}
	opener := NewChunkOpener(key)
	// Reorder: chunk 1 before chunk 0 must fail, and not advance state.
	if _, err := opener.Open(sealed[1]); err == nil {
		t.Fatal("reordered chunk opened successfully")
	}
	for i, want := range chunks {
		got, err := opener.Open(sealed[i])
		if err != nil {
			t.Fatalf("Open %d: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("chunk %d roundtrip mismatch", i)
		}
	}
	// Replay of an old chunk must fail.
	if _, err := opener.Open(sealed[0]); err == nil {
		t.Error("replayed chunk opened successfully")
	}
	// Tampered chunk (fresh stream) must fail auth.
	sealer2 := NewChunkSealer(key)
	s0, _ := sealer2.Seal([]byte("auth me"))
	s0[len(s0)-1] ^= 0xff
	if _, err := NewChunkOpener(key).Open(s0); err == nil {
		t.Error("tampered chunk opened successfully")
	}
	// Wrong key must fail.
	wrong, _ := GenerateFileKey()
	if _, err := NewChunkOpener(wrong).Open(sealed[0]); err == nil {
		t.Error("chunk opened under wrong key")
	}
	// Bad key length is an error from Seal/Open, not a panic.
	if _, err := NewChunkSealer([]byte{1}).Seal([]byte("x")); err == nil {
		t.Error("sealer with short key did not error")
	}
	if _, err := NewChunkOpener(nil).Open(sealed[0]); err == nil {
		t.Error("opener with nil key did not error")
	}
}

func TestPasswordHashAndVerify(t *testing.T) {
	const pw = "correct horse battery staple"
	enc, err := HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=65536,t=3,p=4$") {
		t.Fatalf("unexpected encoded format: %q", enc)
	}
	if !VerifyPassword(pw, enc) {
		t.Error("VerifyPassword rejected correct password")
	}
	if VerifyPassword("wrong password", enc) {
		t.Error("VerifyPassword accepted wrong password")
	}
	if VerifyPassword(pw, "") || VerifyPassword(pw, "garbage") {
		t.Error("VerifyPassword accepted malformed encoding")
	}
	// Absurd cost parameters in a forged encoding must not be honoured.
	forged := strings.Replace(enc, "m=65536", "m=999999999", 1)
	if cls := strings.Contains(forged, "m=999999999"); cls && VerifyPassword(pw, forged) {
		t.Error("VerifyPassword honoured out-of-bounds memory parameter")
	}
	// Fresh salt per hash.
	enc2, _ := HashPassword(pw)
	if enc2 == enc {
		t.Error("HashPassword produced identical encodings (salt reuse?)")
	}
}

func TestVaultSetGetDeleteAndPerms(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vault")
	v := NewVault(dir)
	if err := v.Set("token", "s3cr3t-value"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, err := v.Get("token")
	if err != nil || got != "s3cr3t-value" {
		t.Fatalf("Get = %q, %v", got, err)
	}
	// Overwrite via atomic replace keeps the new value.
	if err := v.Set("token", "rotated"); err != nil {
		t.Fatalf("Set overwrite: %v", err)
	}
	if got, _ := v.Get("token"); got != "rotated" {
		t.Errorf("after overwrite Get = %q", got)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dir, "token.secret"))
		if err != nil {
			t.Fatalf("stat secret: %v", err)
		}
		if perm := info.Mode().Perm(); perm&0o777 != 0o600 {
			t.Errorf("secret mode = %o, want 0600", perm)
		}
		dinfo, _ := os.Stat(dir)
		if perm := dinfo.Mode().Perm(); perm&0o777 != 0o700 {
			t.Errorf("vault dir mode = %o, want 0700", perm)
		}
		// No leftover temp files from the atomic write.
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".tmp-") {
				t.Errorf("leftover temp file %s", e.Name())
			}
		}
	}
	// Path traversal in the name must stay inside the vault.
	if err := v.Set("../../evil", "nope"); err != nil {
		t.Fatalf("Set traversal name: %v", err)
	}
	if got, err := v.Get("../../evil"); err != nil || got != "nope" {
		t.Errorf("sanitized roundtrip = %q, %v", got, err)
	}
	escaped := filepath.Join(filepath.Dir(dir), "evil.secret")
	if _, err := os.Stat(escaped); !os.IsNotExist(err) {
		t.Error("vault name escaped the vault directory")
	}
	if err := v.Delete("token"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := v.Get("token"); err == nil {
		t.Error("Get after Delete succeeded")
	}
	if err := v.Delete("token"); err != nil {
		t.Errorf("Delete of missing secret should be idempotent, got %v", err)
	}
	if _, err := v.Get("never-set"); err == nil {
		t.Error("Get of missing secret succeeded")
	}
}

func TestVaultKeysRoundtrip(t *testing.T) {
	v := NewVault(t.TempDir())
	k := mustKeys(t)
	if err := v.SaveKeys(k); err != nil {
		t.Fatalf("SaveKeys: %v", err)
	}
	loaded, err := v.LoadKeys()
	if err != nil {
		t.Fatalf("LoadKeys: %v", err)
	}
	if !bytes.Equal(loaded.X25519Private, k.X25519Private) ||
		!bytes.Equal(loaded.X25519Public, k.X25519Public) ||
		!bytes.Equal(loaded.Ed25519Private, k.Ed25519Private) ||
		!bytes.Equal(loaded.Ed25519Public, k.Ed25519Public) {
		t.Error("vault keys roundtrip mismatch")
	}
	// Loaded keys are functional: alice (loaded) can decrypt to bob.
	bob := mustKeys(t)
	ct, wrapped, err := EncryptMessage("vault works", loaded.X25519Private, map[string]string{
		"bob-dev": bob.X25519PublicB64(),
	})
	if err != nil {
		t.Fatalf("EncryptMessage with loaded key: %v", err)
	}
	if pt, err := DecryptMessage(ct, wrapped, bob.X25519Private, "bob-dev"); err != nil || pt != "vault works" {
		t.Errorf("decrypt with loaded keys = %q, %v", pt, err)
	}
	// Inconsistent keypair is refused at save time.
	bad := mustKeys(t)
	bad.X25519Public = bob.X25519Public
	if err := v.SaveKeys(bad); err == nil {
		t.Error("SaveKeys accepted mismatched public key")
	}
}

func TestPairingRoundtrip(t *testing.T) {
	k := mustKeys(t)
	code, err := NewPairingCode()
	if err != nil {
		t.Fatalf("NewPairingCode: %v", err)
	}
	if !isSixDigitCode(code) {
		t.Fatalf("NewPairingCode = %q, want 6 digits", code)
	}
	p := &PairingPayload{
		ServerURL:       "https://ciphy.example:8443",
		DeviceID:        "dev-123",
		X25519PublicKey: k.X25519PublicB64(),
		Code:            code,
		ExpiresAt:       time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
	}
	enc, err := EncodePairing(p)
	if err != nil {
		t.Fatalf("EncodePairing: %v", err)
	}
	if strings.Contains(enc, "=") || strings.Contains(enc, "+") || strings.Contains(enc, "/") {
		t.Errorf("encoding is not raw base64url: %q", enc)
	}
	got, err := DecodePairing(enc)
	if err != nil {
		t.Fatalf("DecodePairing: %v", err)
	}
	if got.ServerURL != p.ServerURL || got.DeviceID != p.DeviceID ||
		got.X25519PublicKey != p.X25519PublicKey || got.Code != p.Code ||
		!got.ExpiresAt.Equal(p.ExpiresAt) {
		t.Errorf("pairing roundtrip mismatch: %+v", got)
	}
	// Garbage / tampered inputs fail.
	if _, err := DecodePairing("!!!not-base64!!!"); err == nil {
		t.Error("DecodePairing accepted garbage")
	}
	if _, err := DecodePairing(""); err == nil {
		t.Error("DecodePairing accepted empty string")
	}
	tampered := []byte(enc)
	tampered[0] ^= 0x01
	if _, err := DecodePairing(string(tampered)); err == nil {
		t.Error("DecodePairing accepted tampered payload")
	}
	// Validation at encode time.
	badCode := *p
	badCode.Code = "abc"
	if _, err := EncodePairing(&badCode); err == nil {
		t.Error("EncodePairing accepted non-digit code")
	}
	badURL := *p
	badURL.ServerURL = "javascript://alert(1)"
	if _, err := EncodePairing(&badURL); err == nil {
		t.Error("EncodePairing accepted javascript: URL")
	}
	// Codes are 6 digits across many draws, and vary.
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		c, err := NewPairingCode()
		if err != nil || !isSixDigitCode(c) {
			t.Fatalf("NewPairingCode draw %d = %q, %v", i, c, err)
		}
		seen[c] = true
	}
	if len(seen) < 40 {
		t.Errorf("pairing codes suspiciously repetitive: %d distinct in 50 draws", len(seen))
	}
}
