// Bubble Tea TUI: keyboard-only, mouse-free. Layout adapts to terminal
// width (single column below 60 cols for Termux). CIPHY_NO_TUI / non-TTY /
// TERM=dumb fall back to line mode in tui.go.
package tui

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/Bvesroy/ciphy/internal/client"
	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/Bvesroy/ciphy/internal/cryptoeng"
)

type uiState int

const (
	stateList uiState = iota
	stateChat
	stateSearch
)

type model struct {
	ctx    context.Context
	c      *client.Client
	cfg    *client.Config
	v      *cryptoeng.Vault
	w, h   int
	state  uiState
	convs  []core.Conversation
	cursor int
	open   *core.Conversation
	msgs   []core.Message
	input  string
	status string
	err    string
	search string
	quit   bool

	lastTyping time.Time
}

var (
	titleStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("63"))
	selStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("212"))
	dimStyle   = lipgloss.NewStyle().Faint(true)
	errStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("196"))
)

type convsMsg []core.Conversation
type msgsMsg []core.Message
type errMsg error
type sentMsg struct{ seq int64 }
type tickMsg time.Time

func runBubble(ctx context.Context, c *client.Client, cfg *client.Config, v *cryptoeng.Vault, openConv string) error {
	m := &model{ctx: ctx, c: c, cfg: cfg, v: v, state: stateList, status: "loading…"}
	if openConv != "" {
		m.status = "opening " + openConv
	}
	p := tea.NewProgram(m, tea.WithAltScreen())
	final, err := p.Run()
	if err != nil {
		return err
	}
	if fm, ok := final.(*model); ok && fm.err != "" && fm.quit {
		return fmt.Errorf("%s", fm.err)
	}
	return nil
}

func (m *model) Init() tea.Cmd {
	return tea.Batch(m.loadConvs, tea.Tick(2*time.Second, func(t time.Time) tea.Msg { return tickMsg(t) }))
}

func (m *model) loadConvs() tea.Msg {
	convs, err := m.c.ListConversations(m.ctx)
	if err != nil {
		return errMsg(err)
	}
	sort.Slice(convs, func(i, j int) bool { return convs[i].Name < convs[j].Name })
	return convsMsg(convs)
}

func (m *model) loadMsgs(id core.ConversationID) tea.Cmd {
	return func() tea.Msg {
		msgs, err := m.c.ListMessages(m.ctx, id, 0, 80)
		if err != nil {
			return errMsg(err)
		}
		for i, j := 0, len(msgs)-1; i < j; i, j = i+1, j-1 {
			msgs[i], msgs[j] = msgs[j], msgs[i]
		}
		return msgsMsg(msgs)
	}
}

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
	case tickMsg:
		cmd := tea.Tick(2*time.Second, func(t time.Time) tea.Msg { return tickMsg(t) })
		if m.state == stateChat && m.open != nil {
			return m, tea.Batch(cmd, m.loadMsgs(m.open.ID))
		}
		return m, cmd
	case convsMsg:
		m.convs = msg
		m.status = fmt.Sprintf("%d conversations — ↑/↓ select, enter open, / search, ? help, ctrl+c quit", len(msg))
	case msgsMsg:
		m.msgs = msg
		if m.open != nil && len(msg) > 0 {
			_ = m.c.MarkRead(m.ctx, m.open.ID, msg[len(msg)-1].Seq)
		}
	case sentMsg:
		m.status = fmt.Sprintf("sent (seq %d)", msg.seq)
		if m.open != nil {
			return m, m.loadMsgs(m.open.ID)
		}
	case errMsg:
		m.err = msg.Error()
		m.status = "error: " + m.err
	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func (m *model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if msg.String() == "ctrl+c" {
		m.quit = true
		return m, tea.Quit
	}
	switch m.state {
	case stateList:
		switch msg.String() {
		case "up", "k":
			if m.cursor > 0 {
				m.cursor--
			}
		case "down", "j":
			if m.cursor < len(m.convs)-1 {
				m.cursor++
			}
		case "enter":
			if m.cursor < len(m.convs) && len(m.convs) > 0 {
				cv := m.convs[m.cursor]
				m.open = &cv
				m.state = stateChat
				m.input = ""
				return m, m.loadMsgs(cv.ID)
			}
		case "/":
			m.state = stateSearch
			m.search = ""
		case "?":
			m.status = "keys: ↑↓ navigate · enter open · typing sends in chat · esc back · / search · ctrl+c quit"
		}
	case stateSearch:
		switch msg.String() {
		case "esc":
			m.state = stateList
		case "enter":
			q := m.search
			m.state = stateList
			return m, func() tea.Msg {
				msgs, err := m.c.SearchMessages(m.ctx, q)
				if err != nil {
					return errMsg(err)
				}
				if len(msgs) == 0 {
					return errMsg(fmt.Errorf("no results for %q", q))
				}
				var hits []string
				for _, mm := range msgs {
					hits = append(hits, fmt.Sprintf("[%s] %s", mm.ConversationID, displayBody(m.v, m.cfg, mm.Body, mm.Encrypted, mm.WrappedKeys)))
				}
				m.status = strings.Join(hits, " · ")
				return tickMsg(time.Now())
			}
		case "backspace":
			if len(m.search) > 0 {
				m.search = m.search[:len(m.search)-1]
			}
		default:
			if len(msg.Runes) > 0 {
				m.search += string(msg.Runes)
			}
		}
	case stateChat:
		switch msg.String() {
		case "esc":
			m.state = stateList
			m.open = nil
			m.msgs = nil
			return m, m.loadConvs
		case "enter":
			text := strings.TrimSpace(m.input)
			m.input = ""
			if text == "" {
				return m, nil
			}
			conv := *m.open
			return m, func() tea.Msg {
				sent, err := sendTextMaybeEncrypted(m.ctx, m.c, m.cfg, m.v, conv, text)
				if err != nil {
					return errMsg(err)
				}
				return sentMsg{seq: sent.Seq}
			}
		case "backspace":
			r := []rune(m.input)
			if len(r) > 0 {
				m.input = string(r[:len(r)-1])
			}
		default:
			switch msg.Type {
			case tea.KeyRunes:
				m.input += string(msg.Runes)
			case tea.KeySpace:
				m.input += " "
			}
			if m.open != nil && time.Since(m.lastTyping) > 2*time.Second {
				m.lastTyping = time.Now()
				convID := m.open.ID
				client := m.c
				ctx := m.ctx
				return m, func() tea.Msg {
					_ = client.SendTyping(ctx, convID) // best-effort indicator
					return nil
				}
			}
		}
	}
	return m, nil
}

func (m *model) View() string {
	w := m.w
	if w <= 0 {
		w = 80
	}
	var b strings.Builder
	header := "Ciphy"
	if m.cfg != nil && m.cfg.Username != "" {
		header += " · @" + m.cfg.Username
	}
	if m.c != nil {
		header += " · " + m.c.BaseURL()
	}
	b.WriteString(titleStyle.Render(header) + "\n")
	switch m.state {
	case stateSearch:
		b.WriteString("Search: " + m.search + "▌\n" + dimStyle.Render("(enter run · esc cancel)"))
	case stateChat:
		if m.open != nil {
			b.WriteString("Chat: " + titleStyle.Render(convLabel(*m.open, m.cfg)) + "  (esc back)\n")
		}
		maxLines := 10
		if m.h > 0 && m.h-6 < maxLines {
			maxLines = m.h - 6
			if maxLines < 1 {
				maxLines = 1
			}
		}
		msgs := m.msgs
		if len(msgs) > maxLines {
			msgs = msgs[len(msgs)-maxLines:]
		}
		for _, mm := range msgs {
			body := displayBody(m.v, m.cfg, mm.Body, mm.Encrypted, mm.WrappedKeys)
			if mm.DeletedAt != nil {
				body = "[deleted]"
			}
			line := fmt.Sprintf("[%d] %s: %s", mm.Seq, mm.SenderID, body)
			if w < 60 {
				line = truncate(line, w)
			}
			b.WriteString(line + "\n")
		}
		b.WriteString("› " + m.input + "▌\n")
	default:
		if len(m.convs) == 0 {
			b.WriteString(dimStyle.Render("(no conversations — press ? for help)"))
		}
		for i, cv := range m.convs {
			label := convLabel(cv, m.cfg)
			e2ee := ""
			if cv.E2EE {
				e2ee = " [e2ee]"
			}
			line := fmt.Sprintf("  %s (%s)%s", label, cv.Kind, e2ee)
			if i == m.cursor {
				line = selStyle.Render("▸ " + strings.TrimSpace(line))
			}
			b.WriteString(line + "\n")
		}
	}
	if m.err != "" && m.state != stateChat {
		b.WriteString(errStyle.Render("! "+m.err) + "\n")
	}
	b.WriteString(dimStyle.Render(m.status))
	return b.String()
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n < 1 {
		return ""
	}
	return string(r[:n-1]) + "…"
}
