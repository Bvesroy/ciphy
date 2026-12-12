// render.go turns []core.Message into the viewport's styled text: grouped
// sender labels, glamour-rendered bodies (cached per message ID + width),
// reactions/pinned/edited suffixes, reply quotes and attachment markers.
package tui

import (
	"fmt"
	"sort"
	"strings"

	"github.com/charmbracelet/glamour"
	"github.com/charmbracelet/lipgloss"

	"github.com/Bvesroy/ciphy/internal/core"
)

// glamRendererFor returns the cached glamour renderer for (width, dark),
// rebuilding it — and clearing the body cache — when either changes.
func (m *model) glamRendererFor(width int, dark bool) *glamour.TermRenderer {
	if width < 10 {
		width = 10
	}
	if m.glam != nil && m.glamW == width && m.glamDark == dark {
		return m.glam
	}
	style := "light"
	if dark {
		style = "dark"
	}
	r, err := glamour.NewTermRenderer(
		glamour.WithStandardStyle(style),
		glamour.WithWordWrap(width),
	)
	if err != nil {
		// GLAMOUR_STYLE may name a style file that no longer exists;
		// fall back to auto-detected standard styles.
		r, err = glamour.NewTermRenderer(
			glamour.WithAutoStyle(),
			glamour.WithWordWrap(width),
		)
		if err != nil {
			m.glam = nil
			return nil
		}
	}
	m.glam, m.glamW, m.glamDark = r, width, dark
	m.glamCache = map[string]string{}
	return r
}

// renderBodyMarkdown renders one (already decrypted) body through glamour,
// serving repeats from the per-ID+width cache.
func (m *model) renderBodyMarkdown(msg core.Message, body string, width int) string {
	key := fmt.Sprintf("%s|%d|%s|%d", msg.ID, width, msg.Body, msg.Seq)
	if m.glamCache == nil {
		m.glamCache = map[string]string{}
	}
	if hit, ok := m.glamCache[key]; ok {
		return hit
	}
	out := body
	if r := m.glamRendererFor(width, lipgloss.HasDarkBackground()); r != nil {
		if rendered, err := r.Render(body); err == nil {
			out = strings.TrimRight(rendered, "\n")
			out = strings.TrimRight(out, " \t")
		}
	}
	m.glamCache[key] = out
	return out
}

// senderLabel is the display name for a message sender: "you" for the
// signed-in user, otherwise their (opaque) user ID.
func (m *model) senderLabel(id core.UserID) string {
	if m.cfg != nil && id != "" && id == m.cfg.UserID {
		return "you"
	}
	if id == "" {
		return "unknown"
	}
	return string(id)
}

// messageSuffix builds the trailing markers for a message: reactions
// (" ❤×2" per emoji, sorted for determinism), pinned, edited, attachment.
func (m *model) messageSuffix(msg core.Message) string {
	var b strings.Builder
	if len(msg.Reactions) > 0 {
		emojis := make([]string, 0, len(msg.Reactions))
		for e := range msg.Reactions {
			emojis = append(emojis, e)
		}
		sort.Strings(emojis)
		for _, e := range emojis {
			fmt.Fprintf(&b, " %s×%d", e, len(msg.Reactions[e]))
		}
	}
	if msg.Pinned {
		b.WriteString(" 📌")
	}
	if msg.EditedAt != nil {
		b.WriteString(dimStyle.Render(" (edited)"))
	}
	if len(msg.FileIDs) > 0 {
		b.WriteString(" 📎 " + shortID(string(msg.FileIDs[0])))
	}
	return b.String()
}

// replyLine renders the dim quote line for a reply target, or "" when the
// target is not in the loaded window. Snippet is a single line, 120 runes max.
func (m *model) replyLine(msg core.Message, byID map[core.MessageID]core.Message) string {
	if msg.ReplyTo == "" {
		return ""
	}
	target, ok := byID[msg.ReplyTo]
	if !ok {
		return ""
	}
	body := displayBody(m.v, m.cfg, target.ConversationID, target.Body, target.Encrypted, target.WrappedKeys)
	body = strings.Join(strings.Fields(body), " ")
	body = truncate(body, 120)
	return dimStyle.Render(fmt.Sprintf("↩ %s: %s", m.senderLabel(target.SenderID), body))
}

// renderMessages renders the full message list for the viewport.
//
// Consecutive messages from the same sender form a group: only the first
// carries the coloured sender label + dim HH:MM timestamp; continuation
// lines are indented to align under the body.
func (m *model) renderMessages(msgs []core.Message, width int) string {
	if width < 20 {
		width = 20
	}
	if len(msgs) == 0 {
		return dimStyle.Render("(no messages yet — say hello)")
	}
	byID := make(map[core.MessageID]core.Message, len(msgs))
	for _, msg := range msgs {
		if msg.ID != "" {
			byID[msg.ID] = msg
		}
	}
	const indent = "  "
	var b strings.Builder
	var prevSender core.UserID
	for i, msg := range msgs {
		if i > 0 {
			b.WriteString("\n")
		}
		if q := m.replyLine(msg, byID); q != "" {
			b.WriteString(indent + q + "\n")
		}
		firstOfGroup := i == 0 || msg.SenderID != prevSender
		prevSender = msg.SenderID
		if firstOfGroup {
			name := m.senderLabel(msg.SenderID)
			var label string
			if m.cfg != nil && msg.SenderID == m.cfg.UserID {
				label = accentStyle.Render(name)
			} else {
				label = senderStyle(string(msg.SenderID)).Render(name)
			}
			ts := metaStyle.Render(msg.CreatedAt.Format("15:04"))
			b.WriteString(indent + label + " " + ts + "\n")
		}
		if msg.DeletedAt != nil {
			deleted := lipgloss.NewStyle().Faint(true).Italic(true).Foreground(colDim)
			b.WriteString(indent + deleted.Render("[message deleted]") + m.messageSuffix(msg) + "\n")
			continue
		}
		body := displayBody(m.v, m.cfg, msg.ConversationID, msg.Body, msg.Encrypted, msg.WrappedKeys)
		rendered := m.renderBodyMarkdown(msg, body, width-4)
		// Glamour's document style indents; normalise by trimming trailing
		// blank lines only (leading indent is kept, it reads as a margin).
		rendered = strings.TrimRight(rendered, "\n")
		for _, line := range strings.Split(rendered, "\n") {
			b.WriteString(indent + strings.TrimRight(line, " \t") + "\n")
		}
		// Suffix rides on the last body line: rewrite the just-written
		// trailing newline run by appending before the final newline is
		// complex; instead suffix is appended to the message block by
		// trimming the last newline we added.
		if sfx := m.messageSuffix(msg); sfx != "" {
			cur := b.String()
			cur = strings.TrimSuffix(cur, "\n")
			b.Reset()
			b.WriteString(cur + sfx + "\n")
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// shortID shortens an opaque ID for display (first 8 chars).
func shortID(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}

// snippet collapses whitespace/newlines and truncates to n runes.
func snippet(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	return truncate(s, n)
}
