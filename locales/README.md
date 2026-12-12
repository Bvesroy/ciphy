# Ciphy locales

User-visible strings for the Ciphy CLI/TUI live here as flat JSON
dictionaries of dot-namespaced keys to message templates, one file per
language: `locales/<lang>.json` (for example `locales/en.json`). The
loader in `internal/i18n` is stdlib-only:

```go
b, err := i18n.Load("locales", i18n.DefaultLang())
title := b.T("app.title")                 // "Ciphy"
msg := b.T("auth.logged_in_as", "alice")   // "Logged in as alice"
```

- `i18n.Load(dir, lang)` reads `<dir>/<lang>.json`. `lang` is reduced
  to its primary subtag (`de_DE.UTF-8` → `de`, `fr-FR` → `fr`) and a
  missing locale file falls back to `en.json`. A file that exists but
  does not parse is an error, not a silent fallback.
- `Bundle.T(key, args...)` returns the formatted template, or the key
  itself when the key is missing — incomplete locales stay visible
  instead of rendering blank strings.
- `i18n.DefaultLang()` takes the language from `$CIPHY_LANG`, else
  `$LANG`, else `en` (primary subtag only; empty values and the POSIX
  `C`/`POSIX` locales fall through).

## Coverage status (v1)

| Locale | Keys | Status |
|---|---:|---|
| `en` | 60 | Complete source locale; the key set every translation mirrors. |
| _(others)_ | 0 | Not yet translated. Requests fall back to English. |

The v1 key set covers the app title/tagline, login and registration
prompts, the message composer (including the send placeholder),
connection states, common errors, conversation list headings, help
headings/shortcuts, and a few shared controls (`Retry`, `Close`, …).

## Adding a locale

1. Copy `en.json` to `<lang>.json` using the primary language subtag
   only (`de.json`, `pt.json` — not `de-DE.json`; the loader strips
   region/script suffixes anyway).
2. Translate the **values only**. Keep every key, keep the key order,
   and leave no value empty.
3. Preserve placeholders exactly: same `%v` verbs, same count, same
   order (e.g. `error.invalid_username_length` takes two `%v`s). A
   literal percent sign in a parameterized template must be escaped
   as `%%`.
4. Run `go test ./internal/i18n/` — it loads the shipped `en.json`
   and checks the required keys and placeholder counts.

There is no partial-locale merging yet: a locale file replaces the
English one wholesale, and any key it omits renders as the raw key
string via `T`. Ship only complete files.

## Extraction rules (for CLI/TUI code)

- **One whole sentence or phrase per key.** Never build UI text by
  concatenating fragments: word order, agreement, and punctuation
  differ across languages, so `"Logged in as " + name` cannot be
  translated correctly. Pass the pieces as template arguments
  instead: `"auth.logged_in_as": "Logged in as %v"`.
- **Placeholders are `fmt` verbs, conventionally `%v`.** `%v` accepts
  any Go value (string, int, error, …) without the call site caring
  about the underlying type. Call `T(key)` with no args to get the
  template verbatim, and `T(key, args...)` to format it.
- **Keys are namespaced by surface**, not by sentence:
  `app.*`, `auth.login.*`, `auth.register.*`, `composer.*`,
  `connection.*`, `conversation.*`, `error.*`, `help.*`, `common.*`.
  Add new keys to `en.json` first; translators mirror it.
- **Do not extract** protocol strings, log/debug output, identifiers,
  or values that are data rather than prose (usernames, message
  bodies, server names, URLs). Those stay in code.
- **Numbers and dates are not localized in v1.** `%v` uses Go's
  default formatting (`a.b` decimals, no digit grouping). Locale-aware
  number/date formatting is roadmap work.
- **Pluralization is not supported in v1 (roadmap).** There are no
  plural/gender/select forms: a template with a count gets the raw
  number via `%v`, so grammar that depends on the count (e.g.
  “1 message(s)”) is an English-shaped compromise until plural
  categories land. Avoid adding new count-dependent strings where
  possible; when unavoidable, keep the template count-neutral.
- **Direction (RTL) lives in layout, not in the bundle.** Values are
  plain UTF-8 text with no directional marks added by the loader.
  Future TUI code must use logical start/end alignment so strings in
  RTL locales mirror correctly.

## Roadmap

- Additional locales (complete files, per the steps above).
- Plural/gender selection (e.g. ICU-style categories) in `T`.
- Locale-aware number, date, and relative-time formatting.
- Partial-locale merging over English, once coverage tooling exists
  to report missing keys instead of rendering raw keys.
