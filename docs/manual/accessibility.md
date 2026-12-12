# Accessibility in the Ciphy terminal client

Ciphy's terminal client (`ciphy`) is designed to be used with a keyboard
only, with or without colour, and with a screen reader. This page lists
the settings that make it yours. If any setting below has no effect for
you, that is a bug — please report it (see the end of this page).

## Quick settings

| You want | Do this |
|---|---|
| No colours (plain text, bold/reverse still used for emphasis) | Set `NO_COLOR` (below) |
| Plain prompts instead of the full-screen interface ("line mode") | `CIPHY_NO_TUI=1 ciphy …` |
| Works with a minimal / old terminal | `TERM=dumb ciphy …` — same plain line mode |
| No animation (steady spinner replaced by steady text) | `CIPHY_REDUCED_MOTION=1 ciphy …` |
| Bigger text | Change your **terminal's** font size (below) — Ciphy uses ordinary text |
| Narrow window (phone, split pane) | Resize the window — below 60 columns Ciphy switches to one column |

### No colour: `NO_COLOR`

Ciphy follows the `NO_COLOR` convention used by many command-line tools:
if the variable `NO_COLOR` is set to anything (even `0` or `false`),
Ciphy prints no colour. An empty value (`NO_COLOR=`) means "no opinion"
and colour stays on. Bold, underline and reverse video may still be
used — they are not colour — and every status that colour would have
shown is also written as words (for example `[OK] sent`, `[!] failed`,
`[ ] queued`), so nothing depends on colour alone.

```sh
# macOS / Linux (zsh or bash) — one run:
NO_COLOR=1 ciphy

# every run, in this shell:
export NO_COLOR=1

# fish:
set -x NO_COLOR 1

# Windows PowerShell:
$env:NO_COLOR = "1"; ciphy

# Windows cmd:
set NO_COLOR=1 && ciphy
```

If your terminal theme makes normal text hard to read, try `NO_COLOR=1`
and a high-contrast terminal theme; Ciphy's own text is designed for at
least 4.5:1 contrast, but in 16-colour terminals the colours come from
your terminal theme.

## Line mode: `CIPHY_NO_TUI=1`

The full-screen interface needs a real terminal. **Line mode** is the
same Ciphy, prompt by prompt, in plain lines of text — and everything
you can do in the full-screen interface can be done in line mode,
including reading and sending messages (in order), searching, and
recovering from errors: if sending fails, your typed message is kept
and shown as `queued` rather than lost.

Line mode turns on automatically when Ciphy's standard input or output
is not a terminal (pipes, files, scripts), and when the terminal says
it is very basic (`TERM=dumb`). Force it any time with:

```sh
CIPHY_NO_TUI=1 ciphy            # interactive prompts, plain text
CIPHY_NO_TUI=1 ciphy --help     # all line-mode commands
```

In line mode you will see text prompts like `Message> ` — type your
message and press Enter. Status is written as words on their own lines,
for example:

```text
[ ] queued — will send when connected
[.] sending…
[OK] sent
[!] failed — message kept, press Enter to retry
```

### Reduced motion

Animated spinners and progress bars are replaced with steady status
text — automatically in line mode, and on demand with:

```sh
CIPHY_REDUCED_MOTION=1 ciphy
```

Ciphy never flashes content rapidly. If you are photosensitive, line
mode plus this setting is the calmest combination.

## Keyboard

Everything works from the keyboard; the mouse is never required.
Conventions: **Tab / Shift-Tab** move between parts of the screen,
**arrow keys** move in lists and text, **Enter/Space** choose,
**Esc** goes back one step (every popup can be left this way), **?**
shows help with all keys, and **Ctrl-C** quits (warning first if you
have unsent text). The part of the screen you are currently on is
marked with `>` and highlighting — never by colour alone.

## Using a screen reader

### Recommended: start in line mode

```sh
CIPHY_NO_TUI=1 ciphy
```

Line mode prints each event as a new line of text, in the order it
happens, so your screen reader can read it as it arrives and you can
re-read earlier lines by moving the cursor. Nothing important is shown
only as an animation, an icon, or a coloured dot.

### macOS — VoiceOver with Terminal.app

1. Run `CIPHY_NO_TUI=1 ciphy` in Terminal.app.
2. Move through output with the VoiceOver cursor (**VO + arrow keys**,
   VO is Control-Option by default) or read from the cursor with
   **VO + Shift + Down Arrow**.
3. Use **Cmd-F** in Terminal.app to find text in the conversation
   instead of scrolling through the app.
4. Make the window wide and the font large (below) — in line mode,
   longer lines just wrap.

### Windows — NVDA with Windows Terminal

1. Run `$env:CIPHY_NO_TUI=1; ciphy` in Windows Terminal (PowerShell).
2. Read line by line with NVDA's review cursor, or let NVDA speak new
   lines as they are printed.
3. Use **Ctrl-Shift-F** in Windows Terminal to search back through the
   conversation.
4. If the full-screen interface ever feels hard to follow, line mode
   has exactly the same features with steadier text — prefer it.

### If you try the full-screen interface anyway

The full-screen (TUI) interface redraws the screen in place, which
some screen readers track poorly. It is fully usable with the keyboard,
but if reading feels jumpy or repetitive, switch to line mode — you
lose no features. Below 60 columns, or with `TERM=dumb`, Ciphy already
uses the simpler single-column, plain-text layout.

## Making text bigger or the window narrower

Font size belongs to your terminal, not to Ciphy (Ciphy draws only
ordinary text, so zooming always works):

- **Terminal.app:** `Cmd +` / `Cmd -`
- **iTerm2:** `Cmd +` / `Cmd -` (or pinch)
- **Windows Terminal:** `Ctrl +` / `Ctrl -`
- **GNOME Terminal / Linux:** `Ctrl +` / `Ctrl -`

Narrow windows are supported: drag a pane to about 40 columns wide, or
zoom in — when fewer than 60 columns are available Ciphy lays
everything out in a single column, with nothing cut off at the edge and
nothing needing side-to-side scrolling.

## When something goes wrong

Errors are written as words next to the thing that went wrong, with a
hint for fixing them, and anything you typed is kept:

```text
Username: too short — at least 3 characters
[!] failed — message kept in outbox, will retry
```

If a setting on this page does not work as described — colour stays on
despite `NO_COLOR`, line mode is unavailable, a task can only be done
with the mouse, or your screen reader misses a status — please report
it with your terminal, operating system, screen reader (if any), and
the exact command you ran. That report is how these settings get fixed.
