# Ciphy TUI/CLI Accessibility Audit Plan & Requirements

**Status: NOT VERIFIED until TUI lands; re-audit post-integration.**
Date: 2026-12-12 · Auditor: accessibility-expert · Scope: audit plan +
normative requirements for the planned Go terminal client. This is a
pre-implementation requirements/audit document, **not** a compliance finding
on shipped software.

## 0. Evidence base (what exists today — read-only inspection)

| Fact | Evidence |
|---|---|
| Stack is locked: Go 1.27, Cobra, Bubble Tea + Lip Gloss, termenv under them | `docs/architecture/interface-contract.md:10-11`; `go.mod:7-9` (`bubbletea v1.3.10`, `lipgloss v1.1.0`), `go.mod:24` (`termenv v0.16.0`) |
| `ciphy` (no args) → TUI; non-TTY stdin/stdout must never hang in TUI, must fall back to line mode | `interface-contract.md:101-104`; `docs/architecture/client-architecture.md:98-101` |
| Docker notes require `-it` for TUI and state line-mode fallback without a TTY | `docker/Dockerfile.cli:9-14` |
| Config dir `$CIPHY_HOME` or `~/.ciphy` (`config.json`, `keys.json`, `outbox.json`, 0600) | `interface-contract.md:102-103` |
| UI states to be shown: queued → sending → acknowledged (server returned message with its Seq); never report queued as sent | `client-architecture.md:130-133`, `:139` |
| **No CLI/TUI code exists yet.** `internal/cli/`, `internal/tui/`, `cmd/ciphy/` are absent on disk (`ls` — both dirs and `cmd/` missing); `go.mod` lists Bubble Tea/Lip Gloss/termenv only as indirect deps | directory listing 2026-12-12; `client-architecture.md:6-10` says the same |
| `internal/cli` + `internal/tui` + `cmd/ciphy` are owned by **frontend-specialist**; E2E tests by test-engineer | `interface-contract.md:32-33,39` |

Consequences:

1. Nothing below can be marked PASS/FAIL against running code. Every
   requirement is written as a **testable criterion for the implementer**
   (frontend-specialist) and a **re-audit script** (§8–§9).
2. Env vars `CIPHY_NO_TUI`, `NO_COLOR` handling, `TERM=dumb` handling and a
   reduced-motion control are **requirements in this document**, not
   existing features. `grep -rn CIPHY_NO_TUI|NO_COLOR` over the repo today
   returns nothing. The user manual (`docs/manual/accessibility.md`)
   describes them as the supported settings; it must not be published as
   shipped behaviour until §9 gate passes, or the specific setting removed.
3. Bubble Tea/Lip Gloss have **no DOM and no accessibility tree**. WCAG
   criteria that assume AT-accessible widgets (name/role/value, live
   regions) cannot be satisfied programmatically in the TUI. The terminal
   equivalent is: *the same information as plain, linearly readable text*,
   which is why line-mode equivalence (§5) is a BLOCKER-level requirement,
   not a nice-to-have.

## 1. Method: adapting WCAG 2.2 to a terminal

WCAG 2.2 (W3C Recommendation, 2024-12-12, https://www.w3.org/TR/WCAG22/) is
technology-independent by design. Adaptations used here:

| WCAG idea | Terminal interpretation |
|---|---|
| Keyboard (2.1.1), No Keyboard Trap (2.1.2), Focus Order (2.4.3), Focus Visible (2.4.7), Focus Not Obscured (2.4.11) | Every control reachable/operable by keyboard; a visible "focus" marker on the active component; Tab/arrow order = visual/reading order; modal focus contained but escapable; focus never hidden under a popup/status bar. |
| Use of Color (1.4.1), Sensory Characteristics (1.3.3) | Status/meaning never by colour, position, icon shape or animation alone — always icon/ASCII token **+ word** (§4.3). |
| Contrast Minimum (1.4.3), Non-text Contrast (1.4.11) | 4.5:1 normal text, 3:1 large/UI-boundary/focus-indicator, computed on the **degraded** colour actually emitted for each profile (§4.1). |
| Reflow (1.4.10), Resize Text (1.4.4) | At <60 cols the layout is single-column, nothing requires 2-D scrolling or clipping; text resizing is the terminal's job (§6) but narrower effective width must still reflow. |
| Three Flashes (2.3.1), Pause/Stop/Hide (2.2.2), Animation from Interactions (2.3.3) | No sub-second flashing sequences; spinner/blink/auto-update must be stoppable and respect reduced-motion (§7). |
| Error Identification/Suggestion (3.3.1/3.3.3), Labels (3.3.2), Accessible Authentication (3.3.8) | Errors as text adjacent to the field, input preserved, correction hint given; password prompts allow paste and don't demand memorised puzzles/cognitive tests (§8.1 of checklist, group E). |
| Status Messages (4.1.3) | In a TUI there is no live region; the equivalent is a **text status line that changes are appended to / announced as new lines in line mode**, and in TUI a stable status area whose *text* (not just a spinner glyph) names the state (§5). |
| Target Size Minimum (2.5.8) | Adapted: every interactive element occupies at least one full terminal row (full-width hit area in line-oriented lists), rows do not overlap. Mouse is optional (§3). |

Severity classes used in the checklist:

- **BLOCKER** — function unreachable without a mouse/SR-incompatible mode,
  keyboard trap, flashing >3/s, information exists only in the TUI, or
  `TERM=dumb`/non-TTY hangs. Release-blocking.
- **MAJOR** — contrast below minimum, invisible focus, `NO_COLOR` ignored,
  loss of content/function below 60 cols, input destroyed on error.
- **MINOR** — discoverability/polish gaps that don't block a task.

## 2. Capability & degradation model (normative)

Ciphy must resolve, at startup and on `SIGWINCH`/profile change, one
**profile** and one **mode**, in this precedence (highest first). This
ordering prevents the common bug where `CLICOLOR_FORCE=1` silently
resurrects colour a user who set `NO_COLOR` explicitly refused.

| # | Signal | Required result |
|---|---|---|
| 1 | `CIPHY_NO_TUI` set (any non-empty value) **or** `--no-tui` flag | **Line mode.** No alternate screen, no raw mode, no ANSI cursor control. |
| 2 | stdin or stdout is not a TTY | **Line mode** (locked contract, `interface-contract.md:103-104`). Piped output must be plain text with no escape codes, so `ciphy … \| cat` and CI logs are clean. |
| 3 | `TERM=dumb`, `TERM` empty/unset, or termenv profile `Ascii` | **Line mode + Ascii profile**: no colour, no box-drawing/Unicode glyphs required for meaning (ASCII equivalents `+ - \| > [OK]` etc.), no spinner animation, no cursor addressing. |
| 4 | `NO_COLOR` present and non-empty (any value, incl. `0`/`false`) | **Ascii colour profile** (see §4.2). TUI may still run if a TTY exists, but must carry all meaning without colour. `NO_COLOR=""` (empty) does **not** disable colour. |
| 5 | Explicit `--no-color` flag or config setting | Same as #4; explicit user config/flag **may** override `NO_COLOR` (per no-color.org FAQ) — if Ciphy implements such an override, it must be an explicit flag, never a side effect of `CLICOLOR_FORCE`. |
| 6 | `CLICOLOR_FORCE` non-empty | Must **not** override #1–#4. termenv's `EnvColorProfile` honours `NO_COLOR` + `CLICOLOR_FORCE` (termenv README, below); Ciphy must wrap it so force-colour only applies when no disabling signal above is present. |
| 7 | Otherwise | termenv-detected profile: `TrueColor` → `ANSI256` → `ANSI` (16) → `Ascii`. Styles defined once must be **tested at every degraded step**, because termenv degrades TrueColor⇒256⇒16⇒Ascii and the approximation can drop contrast below §4.1. |

Reference: termenv profiles are `Ascii`, `ANSI`, `ANSI256`, `TrueColor`;
`EnvColorProfile` "also respects the `NO_COLOR` and `CLICOLOR_FORCE`
environment variables" — https://github.com/muesli/termenv (README).
Lip Gloss colour values must be defined so degradation is intentional:
prefer palette/256 values Lip Gloss/termenv map deterministically, and
verify the *emitted* codes, not the authored hex (see script S2, §9).

**Mode-switching requirements**

- R2.1 Switching to line mode (env, pipe, `TERM=dumb`) must never exit
  with an error, hang waiting for TTY input, or leave the terminal in raw
  mode / alternate screen. (BLOCKER)
- R2.2 If the TUI is running and the terminal is resized below 60 cols or
  `TERM` becomes dumb, the TUI must reflow (§6) or offer line mode on the
  spot; it must not draw past the right edge. (MAJOR)
- R2.3 Every environment in the matrix (§9.1) must reach a usable prompt
  within one screenful with no manual intervention. (BLOCKER)

## 3. Keyboard-only operability & focus (hard requirement)

### 3.1 Keyboard

- K1 **No mouse dependency (BLOCKER).** Every action available in the TUI —
  navigate conversations/messages, open, send, edit, delete, react, pin,
  search, manage devices/members, dismiss dialogs — must be completable
  with keyboard only. Mouse support may exist as an enhancement, but:
  (a) enabling mouse reporting must not change keyboard semantics,
  (b) no hover-only content (cf. WCAG 1.4.13 adapted: tooltips, if any,
  must also appear on keyboard focus and be dismissible with Esc
  without moving focus), (c) drag-only operations are forbidden; provide
  the keyboard equivalent (cf. 2.5.7 adapted).
- K2 **No keyboard trap (BLOCKER).** Every modal/dialog/popup must be
  escapable by keyboard (Esc and/or a labelled Back/Cancel control), and
  the exit method must be shown in the dialog. Focus cycling inside a
  modal is correct; being unable to leave is not (2.1.2).
- K3 **No timed keystrokes.** No "press twice within N ms", no chord
  timeouts that punish switch/AT users (2.1.1). (MAJOR)
- K4 **Single-character shortcuts** (e.g. `j/k`, `q`, `?`) must be inactive
  while typing in a text field, must not conflict with the SR/terminal
  (e.g. don't steal Ctrl-C from copy semantics while text is selected),
  and must be listed in an on-screen help (`?` key) reachable from every
  screen (adapted 2.1.4, 2.1.1). Character shortcuts that fire on plain
  letters should have an off/remap path or be scoped to "only when a list,
  not a text field, has focus" — document whichever is chosen. (MAJOR)
- K5 **Standard keys work as expected**: Tab / Shift-Tab move between
  components, arrows move within lists and text, Enter/Space activate,
  Home/End and PgUp/PgDn scroll lists and move in text fields, Esc goes
  back one level, Ctrl-C quits (or cancels the current operation first,
  if one is running — never loses typed input silently). (MAJOR)
- K6 **Quit is always reachable** and never requires confirming through a
  mouse-only prompt. If unsent text exists, quitting must warn and offer
  to keep/discard it (see group E). (MAJOR)

### 3.2 Focus

- F1 **Visible focus, never colour-only (BLOCKER).** The focused component
  must be identifiable by at least two cues, e.g. a left-edge marker
  (`>`) **and** bold/reverse/underline, or reverse **and** brackets.
  Contrast of the focus indicator against adjacent cells ≥ 3:1 adapted
  from WCAG 1.4.11 (non-text) — and, since the marker is often the only
  cue under `NO_COLOR`, it must survive the Ascii profile unchanged in
  structure (bold/reverse/underline are *not* colour; no-color.org
  explicitly scopes `NO_COLOR` to colour only).
- F2 **Focus order = reading order (MAJOR).** Tab/arrow traversal follows
  visual order (top→bottom, left→right in wide mode; top→bottom in
  single-column mode). Initial focus on the primary control of the screen
  (e.g. message list or compose box, consistent across screens — 3.2.3
  consistent navigation, adapted).
- F3 **Predictable focus changes (MAJOR).** Focus alone never changes
  context (no auto-opening conversations on focus, 3.2.1); submitting
  moves focus deliberately (to the error summary on failure, back to the
  compose field with input preserved on success-after-retry). On dialog
  dismiss, focus returns to the invoking control (2.4.3).
- F4 **Focus not obscured (MAJOR).** The focused row is never hidden under
  a status bar, toast, or popup (2.4.11 adapted); lists scroll so the
  focused item is fully visible, including its status text.
- F5 **Focus appearance (MINOR→recommended).** Indicator area at least
  2 cells wide/high where layout allows (adapted 2.4.13 AAA) — full-row
  highlight preferred over a single-cell caret colour change.

## 4. Colour, contrast, `NO_COLOR`

### 4.1 Contrast ratios (testable)

Terminal caveat that the implementer must handle honestly: in the
ANSI-16 and ANSI-256 profiles the *rendered* colours are chosen by the
user's terminal theme, so Ciphy cannot guarantee a ratio for a named
slot (e.g. "red") against an arbitrary user background. The testable
obligation is therefore on the **emitted SGR colour values + the
documented reference palettes**, and on never relying on colour alone
(§4.3) so a hostile theme degrades meaning gracefully.

- C1 **Text contrast (MAJOR).** Every foreground/background text pair Ciphy
  emits must be ≥ **4.5:1** (WCAG 1.4.3 normal text). "Large text" ≥3:1
  (1.4.3) may be used only for genuinely large/headed text; terminal
  headings are not scaled, so **treat all body/status/input text as
  normal text: 4.5:1**. Incidental text (watermarks, disabled controls)
  is exempt per 1.4.3 but disabled controls must still be *identifiable
  as disabled* by text/shape, not colour. (Enhanced 7:1, 1.4.6: MINOR,
  recommended for message bodies.)
- C2 **Non-text/UI contrast (MAJOR).** Component boundaries, focus
  indicator, status icons, scroll indicators and graphical objects whose
  meaning matters: ≥ **3:1** against adjacent colours (1.4.11).
- C3 **Measure the degraded colour, not the source (MAJOR).** For each
  profile (TrueColor, ANSI256, ANSI16) the ratio must be computed from
  the colour termenv/Lip Gloss actually emits for that profile, against
  that profile's assumed background. Method: capture output, decode SGR,
  map 256-palette indices via the standard xterm palette and ANSI-16 via
  a **documented reference theme** (the theme Ciphy's tests pin), compute
  WCAG relative luminance
  `L = 0.2126R+0.7152G+0.0722B` (linearised sRGB) and ratio
  `(L1+0.05)/(L2+0.05)`. Script S2 (§9) gives the formula and a runnable
  checker skeleton. State the reference assumed background (dark and
  light variants both, since `HasDarkBackground()` detection can fail in
  multiplexers — termenv README notes tmux/screen cannot report scheme).
- C4 **Light/dark safety (MAJOR).** If background detection returns
  "unknown", Ciphy must fall back to pairs that keep ≥4.5:1 on the
  *documented default* assumption and must not emit light-grey-on-
  transparent text that vanishes on a light terminal. Test both themes
  in the matrix (§9.1).
- C5 **User theme wins in ANSI16 (MINOR, document).** In ANSI-16 mode
  Ciphy should use semantic slots (default fg/bg, bright variants) rather
  than exotic fixed hues, and the manual must tell users to pick a
  terminal theme with adequate contrast (see manual §"Colour & themes").

### 4.2 `NO_COLOR` and `TERM=dumb`

- N1 `NO_COLOR` present & non-empty ⇒ **no ANSI colour escapes anywhere**
  in stdout/stderr output (TUI decorations included), while bold/underline/
  reverse may remain. `NO_COLOR=""` ⇒ colour allowed. Spec:
  "check for a NO_COLOR environment variable that, when present and not
  an empty string (regardless of its value), prevents the addition of
  ANSI color" — https://no-color.org . (MAJOR; BLOCKER if colour-only
  meaning was the only cue, which §4.3 forbids anyway.)
- N2 `TERM=dumb` (or Ascii profile) ⇒ line mode + ASCII glyphs (§2 #3).
  No escape sequences at all except optionally plain newlines; prompts
  are text (`> `), status is text lines. (BLOCKER if it hangs or draws
  alternate screen.)
- N3 Neither N1 nor N2 may remove **text**: status words, focus markers,
  error messages and labels must be byte-identical in structure across
  profiles (only styling may differ). Diff the stripped text of the same
  screen across profiles — it must match (see S2). (MAJOR)

### 4.3 Never colour-only meaning

- S1 **Status = icon/token + word, always.** Minimum vocabulary (extend
  as the client grows; words are the accessible name, token is redundant
  shape):
  `queued`, `sending…`, `sent`/`acknowledged`, `failed`, `offline`,
  `online`, presence states. Suggested ASCII tokens that survive every
  profile: `[ ] queued`, `[.] sending`, `[OK] sent`, `[!] failed`,
  `[--] offline`. Emoji or coloured dots alone are forbidden. (BLOCKER
  for colour/icon-only; MAJOR for missing word.)
- S2 Focus (§3 F1), selected item, active tab, errors, required fields and
  toggles (on/off) each need a non-colour cue: marker/word/underline/
  bracket/checked-state text. Toggles must *say* their state ("on"/"off",
  "checked"/"not checked"), not just change colour. (MAJOR)
- S3 Instructions must not rely on sensory characteristics alone
  ("press the red button", "the box on the left") (1.3.3 adapted). (MINOR)

## 5. Screen-reader friendliness & line-mode equivalence

Terminals expose text cells to VoiceOver/NVDA/JAWS via the terminal
emulator, not via an app accessibility API. Two failure modes are
characteristic of full-screen TUIs: (a) alternate-screen redraws cause
the SR to re-read the whole screen or nothing, per frame; (b) meaning is
encoded in layout (columns, boxes, spinners) that linearises badly.
Requirements:

- SR1 **Line mode is fully equivalent (BLOCKER).** Every TUI function —
  list/read conversations and messages (in server `Seq` order), open,
  compose/send, edit, delete, react, pin, save/bookmark, search, manage
  members/devices/files as applicable — is reachable and completable in
  line mode (`CIPHY_NO_TUI=1 ciphy …` and via Cobra subcommands), with
  the same data, in the same order, and the same confirmations. The only
  permitted exceptions are inherently ephemeral signals (typing
  indicators, live presence ticks) — and even those must have a text
  equivalent on request (e.g. a `status`/`presence` command), documented
  in the manual. Equivalence is tested by task-parity scripts (§9, S5).
- SR2 **Status as text, not spinner-only (MAJOR).** A spinner glyph with
  no accompanying word is invisible to an SR user and to a `TERM=dumb`
  log. Every spinner/progress/bar must be paired with a text state
  ("sending…", "3 of 12 chunks") that updates as a discrete line in line
  mode and as stable text in the TUI status area (adapted 4.1.3).
  Percent values only from real progress counters — never fabricated
  from elapsed time.
- SR3 **Redraw discipline (MAJOR).** In TUI mode, avoid whole-screen
  re-render on a timer when nothing changed; tick-driven frames
  (spinner, clock) must be the only periodic redraws, and must respect
  §7. An SR user must be able to park the review cursor on a line and
  have it stay put.
- SR4 **No box-drawing-only layout in narrow mode (MAJOR).** Below 60
  cols (and always in `TERM=dumb`/Ascii), layout must not depend on
  `┌─┐│└┘` borders or multi-column tables to convey structure: single
  column, labelled sections (`Messages:`, `> compose:`), plain separators
  (`---`) if any. SRs vocalise box glyphs as noise ("box drawings light
  vertical…") and narrow terminals truncate them into meaninglessness.
  Wide-mode boxes are permitted only if the same screen linearises to
  the narrow text (test S4).
- SR5 **Reading order (MAJOR).** On-screen text order = logical order:
  heading → list (Seq order) → status → input prompt. No information
  conveyed only by screen position (1.3.1/1.3.2 adapted).
- SR6 **Password/other masked input (MINOR).** Masking glyphs are fine,
  but the prompt must name the field ("Password: "), pasting must work
  (3.3.8 adapted — no paste-blocking, no "type it twice from memory"
  puzzles), and a show/hide toggle where the field allows it is
  recommended. Masked input must never echo via the status line.

## 6. Small screens, reflow, font scaling

- R6.1 **<60 columns ⇒ single column (BLOCKER for loss, MAJOR for
  overflow).** At 59, 40, and as low as 24 columns (test widths §9):
  panes stack vertically, no element requires horizontal scrolling,
  no control is clipped off the right edge, and every control remains
  reachable and *fully labelled* — truncating a button label to fit
  while keeping it operable is a failure if the truncated text changes
  meaning (e.g. "Del…" must still be identifiable; prefer stacking/
  shorter explicit labels).
- R6.2 **No two-dimensional scrolling requirement (MAJOR)** adapted from
  1.4.10: vertical scrolling only. Wide data tables (member lists,
  file lists) must reflow to one-row-per-record with wrapped or
  stacked fields below 60 cols.
- R6.3 **Height degradation (MINOR).** At short heights (test 10 rows)
  status + focused item + input remain visible; chrome collapses before
  content does.
- R6.4 **Font scaling is the terminal's job — document it (MINOR).**
  Ciphy renders text cells only (never images of text, 1.4.5 adapted),
  makes no assumption about cell pixel size, and must not use
  pixel-sized layout. Zooming the terminal to 200% reduces columns —
  §6.1 reflow is what keeps that usable. The manual must tell users how
  to enlarge fonts in Terminal.app/iTerm2/Windows Terminal/GNOME etc.
  (done in `accessibility.md`), and Ciphy must not fight the terminal
  (no fixed-width assumptions baked in, e.g. hard-coded 80-col lines
  that overflow a 40-col, 200%-zoom terminal).

## 7. Motion & reduced motion

- M1 **No flashing > 3 flashes/second (BLOCKER).** No flashing content at
  all in practice: no blink attributes (`Blink` in termenv/Lip Gloss),
  no strobing progress bars, no rapid invert. WCAG 2.3.1 (three flashes
  or below threshold) adapted — Ciphy's safe target is **zero**
  deliberate flashes. Spinner frame changes are luminance *steps*, not
  flashes, but see M2/M3.
- M2 **Spinner respects reduced motion (MAJOR).** Ciphy must provide a
  reduced-motion setting — env `CIPHY_REDUCED_MOTION=1` (any non-empty)
  and/or `--reduced-motion` flag and/or config — which disables spinner
  animation, animated bars and cursor blink requests, replacing them
  with static text status (SR2). There is no reliable OS "prefers
  reduced motion" signal readable from a terminal, so Ciphy's own
  setting is the mechanism; the terminal-α lso cannot be queried for it.
  In line mode, `TERM=dumb`, and non-TTY output, motion is **always**
  off (appended text lines only).
- M3 **Auto-updating content is pausable/controllable (MAJOR).**
  Auto-refreshing lists/message arrivals must not steal focus or
  scroll the view under the user (2.2.2 adapted): new-message indicators
  are text ("2 new messages — press <key> to view"), refresh ticks do
  not redraw focused text fields mid-type, and there is a way to pause
  live updates (or they only apply on navigation). Typing to a compose
  field must never be interrupted by a redraw that loses cursor
  position.
- M4 **Terminal cursor blink** is the terminal emulator's setting, not
  Ciphy's; Ciphy must not request blink via attributes. (MINOR)

## 8. Input errors, help, predictability

- E1 **Errors identified in text, attached to the problem (MAJOR).**
  Field errors appear as text at/near the field ("Username: too short —
  at least 3 characters"), are announced in line mode as their own line,
  and focus moves to the error summary/first invalid field on submit
  (3.3.1, 3.3.3, 2.4.3). Colour-only error highlighting is forbidden (§4.3).
- E2 **Input is preserved (MAJOR).** A failed send, failed validation, or
  network error never clears the user's typed text; failed sends go to
  the outbox as `queued` (status word shown) and can be retried with the
  same `client_msg_id` semantics the client layer already guarantees
  (client-architecture §5). No redundant re-entry (3.3.7 adapted).
- E3 **Labels & instructions before input (MAJOR).** Every prompt names
  what is wanted and any constraints (length, format) *before* the user
  types (3.3.2); required fields marked in text (`*` plus word
  "required" in help), not colour alone.
- E4 **Suggestions (MINOR).** Errors include how to fix ("server
  unreachable — message queued, will retry"), mirroring the honest
  degraded behaviour already specified for transports
  (client-architecture §7).
- E5 **Help is always findable (MINOR).** `?`/help key and `--help` in
  every mode, listing keys, modes and the accessibility settings
  (`NO_COLOR`, `CIPHY_NO_TUI`, reduced motion, line-mode commands) —
  adapted 3.2.6/2.4.4. Help itself must obey §2–§7 (plain text in line
  mode, no mouse-only links).
- E6 **No surprises (MINOR).** Context changes only on user request
  (3.2.5): no auto-opening DMs, no modal popups for background events,
  no focus theft on reconnect (reconnect is a status text change).

## 9. Testable checklist & manual test scripts

### 9.1 Environment matrix (run every script row at least once)

| # | Environment | Expected mode/profile |
|---|---|---|
| V1 | TTY, `TERM=xterm-256color`, colour terminal | TUI, TrueColor/ANSI256, full layout ≥80 cols |
| V2 | TTY, `TERM=xterm` (ANSI-16 terminal, e.g. Linux console) | TUI, ANSI16 degradation, contrast per C3 |
| V3 | TTY, `NO_COLOR=1` | TUI (if TTY) or as §2, **no colour escapes**, bold/reverse/markers intact |
| V4 | TTY, `NO_COLOR=` (empty) | Colour allowed (regression guard for N1) |
| V5 | `TERM=dumb` | Line mode, Ascii, no escapes, ASCII glyphs |
| V6 | `CIPHY_NO_TUI=1` on a TTY | Line mode |
| V7 | Piped stdout (`ciphy … \| cat -v`) | Line mode, zero escape bytes |
| V8 | Widths 80 / 60 / 59 / 40 / 24 cols (tmux) | Wide → single-column at <60, nothing clipped |
| V9 | Light terminal theme + dark terminal theme | C4 contrast holds or documented fallback |
| V10 | `CIPHY_REDUCED_MOTION=1` / `--reduced-motion` | No spinner animation/blink; static status text |
| V11 | `CLICOLOR_FORCE=1` + `NO_COLOR=1` | **No colour** (force must not win, §2 #6) |
| V12 | `tmux`/`screen` multiplexer | Colour scheme unknown ⇒ C4 fallback; captures still legible |

### 9.2 Checklist (ID → criterion → severity → script)

Keyboard & focus: K1 no-mouse completion (BLOCKER, S3) · K2 escapable
modals (BLOCKER, S3) · K3 no timed keys, K4 shortcut scoping + help,
K5 standard keys, K6 quit-with-unsent-warning (MAJOR, S3) · F1 two-cue
focus ≥3:1 non-colour survivable (BLOCKER, S2/S3) · F2 order, F3
predictable/restore, F4 not obscured (MAJOR, S3/S4) · F5 indicator size
(MINOR, S4).

Colour: C1 text ≥4.5:1 all profiles/themes, C2 non-text ≥3:1, C3
degraded-colour measurement, C4 light/dark unknown-bg fallback (MAJOR,
S2) · C5 ANSI16 slot guidance (MINOR, manual review) · N1 NO_COLOR
semantics incl. empty-string, N2 TERM=dumb, N3 text-diff invariance
(MAJOR/BLOCKER, S1/S2) · S1 status word+token, S2 non-colour cues,
S3 no sensory-only instructions (§4.3, MAJOR, S2/S5).

SR/line: SR1 task parity TUI↔line (BLOCKER, S5) · SR2 status-as-text,
SR3 redraw discipline, SR4 no box-only narrow layout, SR5 reading order
(MAJOR, S4/S5/S6) · SR6 masked-input labelling/paste (MINOR, S5).

Layout: R6.1 <60 single column no loss/clipping (BLOCKER loss / MAJOR
overflow, S4) · R6.2 vertical-only scroll, R6.3 short-height (MAJOR/
MINOR, S4) · R6.4 no image-of-text, manual documents terminal zoom
(MINOR, S4 + doc review).

Motion: M1 no >3/s flashing / no blink attrs (BLOCKER, S6 grep + watch)
· M2 reduced-motion setting kills animation (MAJOR, S6) · M3 no focus
theft/auto-scroll, pausable updates (MAJOR, S6) · M4 no blink requests
(MINOR, grep).

Errors/help: E1 text errors at field + focus to summary, E2 input
preserved/queued, E3 labels+constraints first, E6 no surprises (MAJOR/
MINOR, S5) · E4 fix suggestions, E5 help everywhere (MINOR, S5).

### 9.3 Manual test scripts (commands)

Prerequisite after the TUI lands (frontend-specialist owns
`cmd/ciphy`; until then these fail at build — that failure *is* the
current NOT VERIFIED evidence):

```bash
go build -o /tmp/ciphy ./cmd/ciphy   # must succeed first
```

**S1 — Escape/colour leakage (N1, N2, §2, V3–V7, V11).** PASS = zero
`ESC [` bytes in the "forbidden" runs; plain readable output.

```bash
# NO_COLOR on a TTY-substitute (script(1) gives a pty on macOS/Linux):
script -qec 'NO_COLOR=1 TERM=xterm-256color /tmp/ciphy --help' /dev/null | grep -P '\x1b\[' && echo FAIL || echo PASS
NO_COLOR= TERM=xterm-256color /tmp/ciphy --help | cat -v   # empty NO_COLOR: must NOT hang; colour is terminal's business
TERM=dumb /tmp/ciphy --help | cat -v                        # no ESC, no box glyphs, plain text
/tmp/ciphy --help | cat -v                                  # piped: no ESC at all
CLICOLOR_FORCE=1 NO_COLOR=1 script -qec '/tmp/ciphy --help' /dev/null | grep -P '\x1b\[' && echo FAIL-force-won || echo PASS
CIPHY_NO_TUI=1 /tmp/ciphy --help | cat -v                   # line mode even on a TTY
```

**S2 — Contrast & text invariance (C1–C4, N3, S1–S3 in §4.3).**
For every fg/bg pair the style table declares, compute the ratio on the
*degraded* values. Runnable checker skeleton (fill `PAIRS` from the
implementer's style definitions × profiles):

```python
def lum(rgb):
    def f(c):
        c = c/255
        return c/12.92 if c <= 0.03928 else ((c+0.055)/1.055)**2.4
    r,g,b = (f(x) for x in rgb); return 0.2126*r+0.7152*g+0.0722*b
def ratio(a,b):
    l1,l2 = sorted([lum(a),lum(b)], reverse=True); return (l1+0.05)/(l2+0.05)
# PAIRS: [(fg_rgb, bg_rgb, kind)] with kind in {text>=4.5, ui>=3.0, focus>=3.0}
# for profile in [truecolor, ansi256, ansi16] and bg in [dark_ref, light_ref]:
#     assert all(ratio(fg,bg) >= need for fg,bg,need in degraded(PAIRS, profile))
```

Plus invariance: capture the same screen under V1/V3/V5 (tmux, S4),
strip ANSI (`sed $'s/\033\\[[0-9;]*m//g'`), and diff — words, status
tokens and focus markers must be identical; only styling may differ.

**S3 — Keyboard-only task completion (K1–K6, F1–F4).** In tmux (no
mouse events sent at all), drive the whole flow with `send-keys`:
open conversation list → open one → type & send → open settings →
toggle a setting → dismiss with Esc → quit. PASS = task completes,
focus marker visible in every capture (`tmux capture-pane -p`),
Esc/Back works from every dialog, `?` opens help, Ctrl-C with unsent
text warns instead of discarding.

```bash
tmux new-session -d -s a11y -x 80 -y 24 '/tmp/ciphy'
tmux send-keys -t a11y Down Down Enter; sleep 1; tmux capture-pane -pt a11y
tmux send-keys -t a11y '?' ; tmux capture-pane -pt a11y   # help visible?
tmux send-keys -t a11y Escape; tmux capture-pane -pt a11y # back, no trap
```

**S4 — Reflow & SR linearisation (R6.1–R6.3, SR4, SR5, F4).**

```bash
for w in 80 60 59 40 24; do
  tmux new-session -d -s a11y -x $w -y 24 '/tmp/ciphy'
  sleep 1; tmux capture-pane -pt a11y > /tmp/ciphy-w$w.txt
  tmux kill-session -t a11y
done
awk '{ if (length($0) > w) print FILENAME": line too long" }' w=59 /tmp/ciphy-w59.txt  # adapt per width
```

PASS = at 59/40/24: single column, every label/control present and
unclipped (compare control inventory vs the 80-col capture), focused
row visible, no box-drawing-dependent structure. Repeat at `-y 10`.

**S5 — Line-mode parity & error recovery (SR1, SR6, E1–E6).** Repeat
one complete task twice — once in TUI, once with
`CIPHY_NO_TUI=1` (and once piped) — using only documented commands:
log in (paste a password; confirm prompt is labelled), send to an
offline server (message shows `queued`, text retained, retry keeps the
same text), submit an invalid username (text error at the field +
how-to-fix), read messages in Seq order. PASS = identical outcomes and
data; no step exists only in one mode.

**S6 — Motion & SR session (M1–M4, SR2, SR3).** (a) Grep audit of the
TUI source: `grep -rn 'Blink\|EnableMouse\|time.Tick\|spinner' internal/tui`
— every hit must be justified behind the reduced-motion switch or
removed; tick intervals must not produce >3 luminance flashes/s.
(b) With `CIPHY_REDUCED_MOTION=1`: trigger a long send; capture 3
frames 1s apart — status *text* may change, glyphs must not animate.
(c) Live SR pass (manual, record tester + AT + terminal + version):
VoiceOver (macOS Terminal.app) and NVDA (Windows Terminal) — read a
conversation, receive a new message, recover from an error, quit —
in line mode first (must be fully completable), then in TUI (record
exactly where linearisation fails, if anywhere). A scripted pass
without a live SR session does not satisfy SR1/S6(c).

### 9.4 Re-audit gate (post-integration)

Re-audit is **required** when `internal/tui` + `cmd/ciphy` land, and
again on any change to styles, keymap, modes, or layout. Evidence to
attach to the re-audit: S1–S6 outputs, the C3 contrast table (per
profile × theme), tmux captures at all §9.1 widths, and dated SR
session notes (S6c). Verdict vocabulary follows the quality contract
(`interface-contract.md:110-114`): PASS / FAIL / WARN / SKIPPED /
NOT VERIFIED — never report skipped as pass. **Release gate: zero
BLOCKERs, zero MAJORs open; MINORs may ship only with filed issues.**
Until then this report, and any conformance claim derived from it,
remains **NOT VERIFIED**.

## 10. Owners & follow-ups

| Owner | Action |
|---|---|
| frontend-specialist (`internal/cli`, `internal/tui`, `cmd/ciphy`) | Implement §2 precedence, §3–§8; ship `CIPHY_NO_TUI`, NO_COLOR/`TERM=dumb` handling, reduced-motion control, status vocabulary; keep business logic free of TUI imports (client-arch C2). |
| test-engineer (`tests/e2e`) | Automate S1–S5 captures/contrasts in CI where headless; S6(c) stays manual. |
| accessibility-expert (me) | Re-audit post-integration per §9.4; withdraw/narrow the NOT VERIFIED banner only on evidence. |
| docs (manual owner) | Publish `docs/manual/accessibility.md` only when its named settings exist; keep manual and §2 precedence in sync. |

## References

- WCAG 2.2 Recommendation — https://www.w3.org/TR/WCAG22/ (criteria cited by number; terminal adaptations are this report's, §1).
- NO_COLOR informal standard — https://no-color.org (present-and-non-empty rule; styling vs colour split; CLI/config override FAQ).
- termenv (profiles, degradation TrueColor⇒256⇒16⇒Ascii, `EnvColorProfile`, multiplexer scheme limits) — https://github.com/muesli/termenv
- Repo contracts: `docs/architecture/interface-contract.md`, `docs/architecture/client-architecture.md`, `docker/Dockerfile.cli`, `go.mod`.
