package i18n

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// repoLocalesDir is the locales/ directory at the repository root,
// relative to this package's directory (where `go test` runs).
func repoLocalesDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join("..", "..", "locales")
	if _, err := os.Stat(filepath.Join(dir, "en.json")); err != nil {
		t.Fatalf("repo locales not found at %s: %v", dir, err)
	}
	return dir
}

func writeLocales(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

func TestLoadEnglish(t *testing.T) {
	b, err := Load(repoLocalesDir(t), "en")
	if err != nil {
		t.Fatalf("Load(en) error = %v", err)
	}
	if b == nil {
		t.Fatal("Load(en) returned nil bundle")
	}
	if got := b.T("app.title"); got != "Ciphy" {
		t.Errorf("app.title = %q, want %q", got, "Ciphy")
	}
	if got := b.T("composer.placeholder"); got == "" || got == "composer.placeholder" {
		t.Errorf("composer.placeholder = %q, want a real template", got)
	}
	if len(*b) < 60 {
		t.Errorf("en bundle has %d keys, want ~60", len(*b))
	}
	for key, val := range *b {
		if strings.TrimSpace(val) == "" {
			t.Errorf("en[%q] is empty", key)
		}
	}
}

func TestLoadFallsBackToEnglish(t *testing.T) {
	dir := writeLocales(t, map[string]string{
		"en.json": `{"greeting": "Hello %v"}`,
	})
	for _, lang := range []string{"de", "fr-FR", "pt_BR", ""} {
		b, err := Load(dir, lang)
		if err != nil {
			t.Errorf("Load(%q) error = %v, want English fallback", lang, err)
			continue
		}
		if got := b.T("greeting", "Ada"); got != "Hello Ada" {
			t.Errorf("Load(%q) greeting = %q, want %q", lang, got, "Hello Ada")
		}
	}
}

func TestLoadPrefersRequestedLocale(t *testing.T) {
	dir := writeLocales(t, map[string]string{
		"en.json": `{"greeting": "Hello"}`,
		"de.json": `{"greeting": "Hallo"}`,
	})
	for _, lang := range []string{"de", "de-DE", "DE_at"} {
		b, err := Load(dir, lang)
		if err != nil {
			t.Errorf("Load(%q) error = %v", lang, err)
			continue
		}
		if got := b.T("greeting"); got != "Hallo" {
			t.Errorf("Load(%q) greeting = %q, want %q", lang, got, "Hallo")
		}
	}
}

func TestLoadErrors(t *testing.T) {
	empty := t.TempDir()
	if _, err := Load(empty, "en"); err == nil {
		t.Error("Load(empty dir, en) error = nil, want error")
	}
	if _, err := Load("", "en"); err == nil {
		t.Error("Load(empty dir arg, en) error = nil, want error")
	}
	if _, err := Load(filepath.Join(empty, "missing"), "de"); err == nil {
		t.Error("Load(missing dir, de) error = nil, want error")
	}

	corrupt := writeLocales(t, map[string]string{"en.json": "{not json"})
	if _, err := Load(corrupt, "en"); err == nil {
		t.Error("Load(corrupt en.json) error = nil, want parse error")
	}
	// A corrupt requested locale is an error too, not a silent fallback.
	corruptDE := writeLocales(t, map[string]string{
		"en.json": `{"greeting": "Hello"}`,
		"de.json": `{"greeting": `,
	})
	if _, err := Load(corruptDE, "de"); err == nil {
		t.Error("Load(corrupt de.json) error = nil, want parse error (no silent fallback)")
	}
}

func TestLoadRejectsPathLikeLang(t *testing.T) {
	dir := writeLocales(t, map[string]string{
		"en.json": `{"greeting": "Hello"}`,
	})
	for _, lang := range []string{"../fr", "fr/../../etc/passwd", "..", "/etc/passwd"} {
		b, err := Load(dir, lang)
		if err != nil {
			t.Errorf("Load(%q) error = %v, want English fallback", lang, err)
			continue
		}
		if got := b.T("greeting"); got != "Hello" {
			t.Errorf("Load(%q) greeting = %q, want %q", lang, got, "Hello")
		}
	}
}

func TestTFormatting(t *testing.T) {
	b := Bundle{
		"welcome":        "Hello, %v!",
		"range":          "%v–%v",
		"plain":          "No placeholders",
		"literal_syntax": "100%% sure, %v",
	}

	if got, want := b.T("welcome", "Ada"), "Hello, Ada!"; got != want {
		t.Errorf("T(welcome, Ada) = %q, want %q", got, want)
	}
	if got, want := b.T("range", 3, 32), "3–32"; got != want {
		t.Errorf("T(range, 3, 32) = %q, want %q", got, want)
	}
	if got, want := b.T("literal_syntax", "yes"), "100% sure, yes"; got != want {
		t.Errorf("T(literal_syntax, yes) = %q, want %q", got, want)
	}
	// No args: template verbatim, %v untouched.
	if got, want := b.T("welcome"), "Hello, %v!"; got != want {
		t.Errorf("T(welcome) = %q, want %q", got, want)
	}
	if got, want := b.T("plain"), "No placeholders"; got != want {
		t.Errorf("T(plain) = %q, want %q", got, want)
	}
}

func TestTMissingKeyReturnsKey(t *testing.T) {
	b := Bundle{"present": "here"}
	if got := b.T("absent.key"); got != "absent.key" {
		t.Errorf("missing key = %q, want the key itself", got)
	}
	if got := b.T("absent.key", "Ada"); got != "absent.key" {
		t.Errorf("missing key with args = %q, want the key itself", got)
	}

	empty := Bundle{}
	if got := empty.T("anything"); got != "anything" {
		t.Errorf("empty bundle key = %q, want %q", got, "anything")
	}

	var nb *Bundle
	if got := nb.T("anything", 1); got != "anything" {
		t.Errorf("nil bundle key = %q, want %q", got, "anything")
	}
}

func TestKeysSorted(t *testing.T) {
	b := Bundle{"zeta": "z", "app.title": "Ciphy", "auth.login.title": "Log in"}
	want := []string{"app.title", "auth.login.title", "zeta"}
	if got := b.Keys(); !reflect.DeepEqual(got, want) {
		t.Errorf("Keys() = %v, want %v", got, want)
	}

	var nb *Bundle
	if got := nb.Keys(); len(got) != 0 {
		t.Errorf("nil bundle Keys() = %v, want empty", got)
	}

	// Keys of the shipped en bundle agree with the bundle itself.
	en, err := Load(repoLocalesDir(t), "en")
	if err != nil {
		t.Fatalf("Load(en) error = %v", err)
	}
	keys := en.Keys()
	if len(keys) != len(*en) {
		t.Errorf("en Keys() has %d entries, bundle has %d", len(keys), len(*en))
	}
	for i := 1; i < len(keys); i++ {
		if keys[i-1] >= keys[i] {
			t.Errorf("en Keys() not strictly sorted at %d: %q >= %q", i, keys[i-1], keys[i])
			break
		}
	}
}

func TestDefaultLang(t *testing.T) {
	cases := []struct {
		name      string
		ciphyLang string
		lang      string
		want      string
	}{
		{"ciphy wins", "de_DE.UTF-8", "fr_FR", "de"},
		{"ciphy dash", "pt-BR", "", "pt"},
		{"lang dash", "", "es-ES", "es"},
		{"lang underscore", "", "en_US.UTF-8", "en"},
		{"both empty", "", "", "en"},
		{"case folded", "FR_fr", "", "fr"},
		{"posix C falls back", "C", "C.UTF-8", "en"},
		{"posix then lang", "POSIX", "it_IT", "it"},
		{"whitespace trimmed", "  de_AT  ", "", "de"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CIPHY_LANG", tc.ciphyLang)
			t.Setenv("LANG", tc.lang)
			if got := DefaultLang(); got != tc.want {
				t.Errorf("DefaultLang() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestEnglishBundleCoversRequiredKeys(t *testing.T) {
	b, err := Load(repoLocalesDir(t), "en")
	if err != nil {
		t.Fatalf("Load(en) error = %v", err)
	}
	required := []string{
		"app.title",
		"auth.login.username", "auth.login.password", "auth.login.submit",
		"auth.register.username", "auth.register.password",
		"auth.register.password_confirm", "auth.register.submit",
		"composer.placeholder",
		"connection.connected", "connection.connecting",
		"connection.reconnecting", "connection.disconnected",
		"error.generic",
		"help.title", "help.navigation", "help.messaging",
		"help.keyboard_shortcuts",
	}
	for _, key := range required {
		if _, ok := (*b)[key]; !ok {
			t.Errorf("en bundle missing required key %q", key)
		}
	}
	// Parameterized templates use %v placeholders.
	for key, wantVerbs := range map[string]int{
		"app.version":                   1,
		"auth.logged_in_as":             1,
		"connection.failed":             1,
		"error.invalid_username_length": 2,
		"error.invalid_password_length": 1,
	} {
		tmpl, ok := (*b)[key]
		if !ok {
			t.Errorf("en bundle missing key %q", key)
			continue
		}
		if n := strings.Count(tmpl, "%v"); n != wantVerbs {
			t.Errorf("%q = %q, want %d %%v placeholder(s)", key, tmpl, wantVerbs)
		}
	}
}
