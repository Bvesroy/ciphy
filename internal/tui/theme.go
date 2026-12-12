// theme.go holds the Ciphy TUI's lipgloss styles and the deterministic
// sender-colour palette. Kept separate from bubble.go so the layout model
// stays about behaviour, not paint.
package tui

import (
	"hash/fnv"

	"github.com/charmbracelet/lipgloss"
)

// Accent / status colours (ANSI 256 palette, safe on most terminals).
const (
	colAccent      = lipgloss.Color("63")  // brand indigo
	colAccentLight = lipgloss.Color("212") // selection / own messages
	colDim         = lipgloss.Color("240")
	colOK          = lipgloss.Color("42")  // connected green
	colWarn        = lipgloss.Color("220") // reconnecting yellow
	colErr         = lipgloss.Color("196") // offline / errors red
	colBorderDim   = lipgloss.Color("238")
)

var (
	titleStyle  = lipgloss.NewStyle().Bold(true).Foreground(colAccent)
	selStyle    = lipgloss.NewStyle().Bold(true).Foreground(colAccentLight)
	dimStyle    = lipgloss.NewStyle().Foreground(colDim)
	errStyle    = lipgloss.NewStyle().Foreground(colErr)
	accentStyle = lipgloss.NewStyle().Bold(true).Foreground(colAccentLight)
	metaStyle   = lipgloss.NewStyle().Faint(true).Foreground(colDim)

	// Sidebar list title: dim caps ("CONVERSATIONS").
	sidebarTitleStyle = lipgloss.NewStyle().Bold(true).Foreground(colDim)

	// Composer borders: accent when the chat pane has focus, dim otherwise.
	composerFocusedStyle = lipgloss.NewStyle().
				Border(lipgloss.RoundedBorder()).
				BorderForeground(colAccent)
	composerBlurredStyle = lipgloss.NewStyle().
				Border(lipgloss.RoundedBorder()).
				BorderForeground(colBorderDim)

	// Full-help overlay box.
	helpBoxStyle = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(colAccent).
			Padding(1, 2)
)

// senderPalette is the fixed 8-colour rotation assigned to message senders
// by deterministic FNV-1a hash of their user ID (see senderColor).
var senderPalette = [8]lipgloss.Color{
	lipgloss.Color("212"), // pink
	lipgloss.Color("81"),  // cyan
	lipgloss.Color("114"), // green
	lipgloss.Color("178"), // gold
	lipgloss.Color("141"), // violet
	lipgloss.Color("75"),  // blue
	lipgloss.Color("209"), // orange
	lipgloss.Color("121"), // mint
}

// senderColor returns the palette colour for a user ID: FNV-1a hash mod 8,
// so the same sender always renders in the same colour across messages,
// restarts and widths.
func senderColor(userID string) lipgloss.Color {
	h := fnv.New32a()
	_, _ = h.Write([]byte(userID))
	return senderPalette[h.Sum32()%uint32(len(senderPalette))]
}

// senderStyle returns the bold style in a sender's palette colour.
func senderStyle(userID string) lipgloss.Style {
	return lipgloss.NewStyle().Bold(true).Foreground(senderColor(userID))
}

// connState is the header connection indicator.
type connState int

const (
	connOffline connState = iota
	connReconnecting
	connConnected
)

// connLabel renders the header connection glyph + word in its status colour.
func (s connState) label() string {
	switch s {
	case connConnected:
		return lipgloss.NewStyle().Foreground(colOK).Render("● connected")
	case connReconnecting:
		return lipgloss.NewStyle().Foreground(colWarn).Render("◌ reconnecting")
	default:
		return lipgloss.NewStyle().Foreground(colErr).Render("○ offline")
	}
}
