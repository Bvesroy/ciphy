// Package i18n is Ciphy's tiny, stdlib-only localization bundle.
//
// A Bundle is a flat map of dot-namespaced keys ("composer.placeholder")
// to message templates. Templates may contain fmt verbs (conventionally
// %v, so any Go value can be substituted); Bundle.T runs them through
// fmt.Sprintf when arguments are supplied. A missing key is returned
// unchanged, so an incomplete locale or a not-yet-extracted string stays
// visible in the UI instead of rendering blank.
//
// Numbers, dates, plurals, and gendered forms are deliberately not
// handled yet (see locales/README.md): formatting is Go's default, and
// strings whose grammar depends on a count are a known v1 limitation.
package i18n

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Bundle is a set of message templates keyed by dot-namespaced key,
// e.g. "app.title" or "connection.failed".
type Bundle map[string]string

// fallbackLang is the locale every request eventually falls back to.
const fallbackLang = "en"

// Load reads the locale file for lang from dir ("<dir>/<lang>.json").
//
// lang is normalized to its primary language subtag: surrounding space
// is trimmed, case is folded, and everything from the first '_' or '-'
// onward is dropped ("de_DE.UTF-8" and "fr-FR" become "de" and "fr").
// Values that are not a plain alphabetic subtag (path separators, "..",
// the POSIX "C"/"POSIX" locales) normalize to nothing and fall back to
// English, which also keeps lang from escaping dir.
//
// If the requested locale file does not exist, Load falls back to
// en.json. A file that exists but fails to parse is an error rather
// than a silent fallback: a corrupt installed locale should surface,
// not masquerade as English. Load likewise errors when neither file
// exists.
func Load(dir, lang string) (*Bundle, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("i18n: locales directory is empty")
	}

	candidates := make([]string, 0, 2)
	if want := normalizeLang(lang); want != "" {
		candidates = append(candidates, want)
	}
	if len(candidates) == 0 || candidates[0] != fallbackLang {
		candidates = append(candidates, fallbackLang)
	}

	for _, candidate := range candidates {
		path := filepath.Join(dir, candidate+".json")
		data, err := os.ReadFile(path) // #nosec G304 -- locale files under the configured locales dir
		if err != nil {
			if os.IsNotExist(err) {
				continue // missing locale: try the next candidate
			}
			return nil, fmt.Errorf("i18n: read locale %s: %w", path, err)
		}
		var bundle Bundle
		if err := json.Unmarshal(data, &bundle); err != nil {
			return nil, fmt.Errorf("i18n: parse locale %s: %w", path, err)
		}
		if bundle == nil { // file contained "null"
			bundle = Bundle{}
		}
		return &bundle, nil
	}

	return nil, fmt.Errorf("i18n: no locale file for %q (also tried %s) in %s",
		lang, fallbackLang+".json", dir)
}

// T returns the template for key, formatted with args via fmt.Sprintf
// when args are supplied. Templates should use %v placeholders:
//
//	b.T("auth.logged_in_as", "alice") // "Logged in as alice"
//
// With no args the template is returned verbatim (a literal %v stays
// visible rather than rendering "%!v(MISSING)"). A missing key — or a
// nil Bundle — returns key unchanged. Note that a literal percent sign
// in a parameterized template must be escaped as %% for Sprintf.
func (b *Bundle) T(key string, args ...any) string {
	if b == nil {
		return key
	}
	tmpl, ok := (*b)[key]
	if !ok {
		return key
	}
	if len(args) == 0 {
		return tmpl
	}
	return fmt.Sprintf(tmpl, args...)
}

// Keys returns the bundle's keys in sorted order, for coverage checks
// and debugging. A nil Bundle yields an empty slice.
func (b *Bundle) Keys() []string {
	if b == nil {
		return []string{}
	}
	keys := make([]string, 0, len(*b))
	for k := range *b {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// DefaultLang reports the preferred language from the environment:
// $CIPHY_LANG if set, else $LANG, else "en". Only the primary subtag
// is kept and it is lowercased — "de_DE.UTF-8" → "de", "fr-FR" → "fr".
// Empty values and the POSIX "C"/"POSIX" locales fall through to the
// next source (and finally to "en").
func DefaultLang() string {
	for _, env := range []string{"CIPHY_LANG", "LANG"} {
		if lang := normalizeLang(os.Getenv(env)); lang != "" {
			return lang
		}
	}
	return fallbackLang
}

// normalizeLang reduces a locale-ish string to a lowercase primary
// language subtag, or "" when the value carries no usable language.
// The subtag runs until the first '_', '-', or '.'; it must then be
// at least two ASCII letters, which rejects path-like input such as
// "../fr" or "fr/../../etc" (their prefixes contain '.' or '/').
func normalizeLang(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if i := strings.IndexAny(s, "_-."); i >= 0 {
		s = s[:i]
	}
	s = strings.ToLower(s)
	if s == "c" || s == "posix" {
		return ""
	}
	if len(s) < 2 {
		return ""
	}
	for _, r := range s {
		if r < 'a' || r > 'z' {
			return ""
		}
	}
	return s
}
