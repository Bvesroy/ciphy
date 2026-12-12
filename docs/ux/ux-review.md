# Terminal UX Review (preliminary, 2026-12-12)

Reviewer lane: ux-reviewer (checklist applied at integration; re-verify
against the shipped TUI/CLI).

## First run

- `ciphersy` with no config must say what to do next (register/login/server)
  instead of a blank screen or stack trace. Line mode does this; TUI does on
  load error status line. **Check:** fresh `$CIPHY_HOME` → `ciphersy` prints
  actionable guidance.
- `server list` default URL (127.0.0.1:8080 in help) vs server default
  :8787: unify docs to 8787 to avoid first-run confusion. (Known mismatch —
  fix in help text.)

## Layout & navigation

- Lists first, chat second; esc returns to list; ctrl+c quits everywhere.
- Width <60 (Termux): single column, truncated lines (implemented in TUI).
- No mouse dependency anywhere (hard rule, met by design).
- Command palette: `/` opens search in TUI; line mode `/open|/list|/search|
  /upload|/quit`. Discoverability via `?` help status line.

## Composer ergonomics

- Enter sends in TUI chat (single-line composer v1). Multiline editing is a
  known gap — line mode users can paste multi-line text; TUI multiline is
  PLANNED. Documented limitation, not hidden.

## Errors

- Every CLI error must name the fix (`run ciphersy login first`, `re-run to
  resume` on failed chunk upload). Server `{error}` strings are designed
  assertion-friendly (full context kept server-side).

## Accessibility interplay

See docs/manual/accessibility.md: NO_COLOR, TERM=dumb, CIPHY_NO_TUI line
equivalence, screen-reader-friendly line mode. Status is text, never color-only.

## Priorities

- P0: first-run guidance; help/flag consistency (`ciphersy help-topics`).
- P1: TUI multiline composer; conversation-shared file listing (TD-10).
- P2: command palette beyond search; message jump-to-seq in TUI.
