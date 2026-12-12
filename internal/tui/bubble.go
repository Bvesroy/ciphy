// Bubble Tea TUI: keyboard-only, mouse-free, multi-pane chat interface.
//
// Layout (top to bottom): header bar, then a horizontal body with a
// conversations sidebar (bubbles/list, filterable) beside the main pane
// (conversation header, bubbles/viewport of glamour-rendered messages,
// typing indicator, bordered composer), then a footer with bubbles/help.
// Tab moves focus between sidebar and chat; '?' toggles a full-help
// overlay. Realtime events arrive via client.Syncer (see runBubble) and
// are drained on a 200ms tick; the older 2s poll remains as a fallback.
// CIPHY_NO_TUI / non-TTY / TERM=dumb fall back to line mode in tui.go.
package tui

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/help"
	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/glamour"
	"github.com/charmbracelet/lipgloss"

	"github.com/Bvesroy/ciphy/internal/client"
	"github.com/Bvesroy/ciphy/internal/core"
	"github.com/Bvesroy/ciphy/internal/cryptoeng"
)

// uiState is which pane has keyboard focus. The stateList/stateChat names
// are kept as aliases of the focus constants so older references and the
// model_test harness keep compiling where possible.
type uiState int

const (
	focusSidebar uiState = iota
	focusChat
	focusCodePrompt // masked room-code entry for code-protected rooms
)

const (
	stateList = focusSidebar
	stateChat = focusChat
)

// convItem is one sidebar row: the conversation plus the label/preview/
// unread badge the delegate renders. Rebuilt whenever unread counts or
// previews change (see model.rebuildListItems).
type convItem struct {
	conv    core.Conversation
	label   string
	preview string
	unread  int
}

func (it convItem) FilterValue() string { return it.label }

// convDelegate renders two-line sidebar rows:
//
//	▸ @alice ·N            (name line; cursor + bold when selected)
//	  [e2ee] last message… (dim preview line)
//
// Kind is a text prefix ("@" DM, "#" group/channel) rather than emoji to
// avoid width problems in narrow terminals.
type convDelegate struct{}

func (convDelegate) Height() int  { return 2 }
func (convDelegate) Spacing() int { return 0 }
func (convDelegate) Update(_ tea.Msg, _ *list.Model) tea.Cmd {
	return nil
}

func (convDelegate) Render(w io.Writer, m list.Model, index int, item list.Item) {
	it, ok := item.(convItem)
	if !ok {
		return
	}
	selected := index == m.Index()
	nameStyle := lipgloss.NewStyle()
	if selected {
		nameStyle = selStyle
	}
	var b strings.Builder
	if selected {
		b.WriteString(selStyle.Render("▸ "))
	} else {
		b.WriteString("  ")
	}
	b.WriteString(kindPrefix(it.conv.Kind))
	b.WriteString(nameStyle.Render(it.label))
	if it.unread > 0 {
		b.WriteString(accentStyle.Render(fmt.Sprintf(" •%d", it.unread)))
	}
	if it.conv.E2EE {
		b.WriteString(dimStyle.Render(" [e2ee]"))
	}
	b.WriteString("\n  ")
	preview := it.preview
	if preview == "" {
		preview = dimStyle.Render("(no messages yet)")
	} else {
		preview = dimStyle.Render(preview)
	}
	b.WriteString(preview)
	_, _ = io.WriteString(w, b.String())
}

func kindPrefix(kind string) string {
	switch kind {
	case core.KindDM:
		return "@"
	case core.KindGroup, core.KindChannel, core.KindCommunity, core.KindRoomPublic, core.KindRoomPrivate:
		return "#"
	default:
		if kind != "" {
			return "#"
		}
		return ""
	}
}

// Key bindings for the footer help (bubbles/help).
var (
	bindNavUp    = key.NewBinding(key.WithKeys("up", "k"), key.WithHelp("↑↓", "navigate"))
	bindOpen     = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "open"))
	bindFilter   = key.NewBinding(key.WithKeys("/"), key.WithHelp("/", "filter"))
	bindTab      = key.NewBinding(key.WithKeys("tab"), key.WithHelp("tab", "switch pane"))
	bindHelp     = key.NewBinding(key.WithKeys("?"), key.WithHelp("?", "help"))
	bindQuit     = key.NewBinding(key.WithKeys("ctrl+c"), key.WithHelp("ctrl+c", "quit"))
	bindSend     = key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "send"))
	bindScroll   = key.NewBinding(key.WithKeys("pgup", "pgdown"), key.WithHelp("pgup/pgdn", "scroll"))
	bindBack     = key.NewBinding(key.WithKeys("esc"), key.WithHelp("esc", "conversations"))
	bindTypeHint = key.NewBinding(key.WithKeys("a-z"), key.WithHelp("type", "message"))
)

type model struct {
	ctx    context.Context
	c      *client.Client
	cfg    *client.Config
	v      *cryptoeng.Vault
	w, h   int
	state  uiState
	convs  []core.Conversation
	cursor int // mirror of list.Index(), kept for tests/debugging
	open   *core.Conversation
	msgs   []core.Message
	status string
	err    string
	quit   bool

	lastTyping time.Time

	// Components.
	list      list.Model
	viewport  viewport.Model
	input     textinput.Model
	codeInput textinput.Model
	help      help.Model
	inited    bool

	// Sidebar extras.
	unread   map[core.ConversationID]int
	previews map[core.ConversationID]string

	// Realtime.
	events      chan core.Event
	disc        chan error
	cancelSync  context.CancelFunc
	conn        connState
	pendingOpen string

	// Typing indicator (incoming).
	typingUser  string
	typingUntil time.Time

	// Help overlay.
	showHelp bool

	// Layout (recomputed in applySize).
	sidebarW      int
	sidebarShown  bool
	mainW         int
	bodyH         int
	vpW, vpH      int
	renderedWidth int
	renderSig     string

	// Glamour cache (see render.go).
	glam      *glamour.TermRenderer
	glamW     int
	glamDark  bool
	glamCache map[string]string

	pollCount int
}

type convsMsg []core.Conversation
type msgsMsg []core.Message
type errMsg error
type sentMsg struct{ seq int64 }
type tickMsg time.Time

type codeResultMsg struct {
	ok     bool
	convID core.ConversationID
	key    []byte
	err    error
}

func runBubble(ctx context.Context, c *client.Client, cfg *client.Config, v *cryptoeng.Vault, openConv string) error {
	syncCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	m := &model{
		ctx:         ctx,
		c:           c,
		cfg:         cfg,
		v:           v,
		state:       focusSidebar,
		status:      "loading…",
		events:      make(chan core.Event, 64),
		disc:        make(chan error, 1),
		cancelSync:  cancel,
		conn:        connReconnecting,
		pendingOpen: openConv,
		unread:      map[core.ConversationID]int{},
		previews:    map[core.ConversationID]string{},
		glamCache:   map[string]string{},
	}
	if openConv != "" {
		m.status = "opening " + openConv
	}
	// Realtime sync: forwards events/disconnects into channels the model
	// drains on its 200ms tick (non-blocking sends drop on overflow rather
	// than stalling the websocket read loop — the 2s poll covers drops).
	if c != nil {
		syncer := &client.Syncer{
			Client: c,
			OnEvent: func(ev core.Event) {
				select {
				case m.events <- ev:
				default:
				}
			},
			OnDisconnect: func(err error) {
				select {
				case m.disc <- err:
				default:
				}
			},
		}
		go func() { _ = syncer.Run(syncCtx) }()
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
	m.ensureInit()
	cmds := []tea.Cmd{
		m.loadConvs,
		tea.Tick(200*time.Millisecond, func(t time.Time) tea.Msg { return tickMsg(t) }),
	}
	if m.state == focusChat {
		cmds = append(cmds, m.input.Focus())
	}
	return tea.Batch(cmds...)
}

// ensureInit lazily builds components so a zero-value-ish model (as built
// by tests via struct literal) still renders and handles keys.
func (m *model) ensureInit() {
	if m.inited {
		return
	}
	m.inited = true
	if m.unread == nil {
		m.unread = map[core.ConversationID]int{}
	}
	if m.previews == nil {
		m.previews = map[core.ConversationID]string{}
	}
	if m.glamCache == nil {
		m.glamCache = map[string]string{}
	}
	if m.events == nil {
		m.events = make(chan core.Event, 64)
	}
	if m.disc == nil {
		m.disc = make(chan error, 1)
	}
	delegate := convDelegate{}
	m.list = list.New(m.convItems(), delegate, 30, 10)
	m.list.Title = "CONVERSATIONS"
	m.list.Styles.Title = sidebarTitleStyle
	m.list.SetShowTitle(true)
	m.list.SetShowStatusBar(false)
	m.list.SetShowPagination(false)
	m.list.SetShowHelp(false)
	m.list.SetFilteringEnabled(true)
	if m.state == focusChat {
		m.list.SetShowTitle(true)
	}

	m.viewport = viewport.New(40, 10)
	m.viewport.MouseWheelEnabled = false

	m.input = textinput.New()
	m.input.Prompt = "› "
	m.input.Placeholder = "Message #conv…  (enter ↵ send · tab panes)"
	m.input.CharLimit = 4000
	m.input.PlaceholderStyle = dimStyle

	m.codeInput = textinput.New()
	m.codeInput.Prompt = "Code: "
	m.codeInput.Placeholder = "Enter room code…"
	m.codeInput.EchoMode = textinput.EchoPassword
	m.codeInput.CharLimit = 200

	m.help = help.New()
	m.applySize()
}

func (m *model) convItems() []list.Item {
	items := make([]list.Item, 0, len(m.convs))
	for _, cv := range m.convs {
		items = append(items, convItem{
			conv:    cv,
			label:   convLabel(cv, m.cfg),
			preview: snippet(m.previews[cv.ID], 40),
			unread:  m.unread[cv.ID],
		})
	}
	return items
}

// rebuildListItems refreshes sidebar rows (unread/previews changed),
// preserving the selected conversation where possible.
func (m *model) rebuildListItems() {
	selID := core.ConversationID("")
	if sel, ok := m.list.SelectedItem().(convItem); ok {
		selID = sel.conv.ID
	} else if m.open != nil {
		selID = m.open.ID
	}
	if m.open != nil && selID == "" {
		selID = m.open.ID
	}
	_ = m.list.SetItems(m.convItems())
	for i, cv := range m.convs {
		if cv.ID == selID {
			m.list.Select(i)
			break
		}
	}
	m.cursor = m.list.Index()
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

// markReadCmd best-effort marks seq read in a conversation.
func (m *model) markReadCmd(id core.ConversationID, seq int64) tea.Cmd {
	if seq == 0 {
		return nil
	}
	return func() tea.Msg {
		_ = m.c.MarkRead(m.ctx, id, seq)
		return nil
	}
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// applySize recomputes pane geometry from m.w/m.h:
//
//	sidebarW = clamp(w*0.3, 22, 36); hidden full-width chat when w<70
//	and the chat pane is focused. vpH = h − header(1) − convHeader(2) −
//	typing(1) − composer(3) − footer(1), min 3.
func (m *model) applySize() {
	w, h := m.w, m.h
	if w <= 0 {
		w = 80
	}
	if h <= 0 {
		h = 24
	}
	m.bodyH = h - 2 // header + footer
	if m.bodyH < 3 {
		m.bodyH = 3
	}
	m.sidebarShown = w >= 70 || m.state != focusChat
	m.sidebarW = clampInt(w*3/10, 22, 36)
	if m.sidebarW > w-20 {
		m.sidebarW = w - 20
	}
	if m.sidebarW < 0 {
		m.sidebarW = 0
	}
	if m.sidebarShown {
		m.mainW = w - m.sidebarW - 1 // sidebar right border
	} else {
		m.mainW = w
		m.sidebarW = 0
	}
	if m.mainW < 10 {
		m.mainW = 10
	}
	// Sidebar inner width: outer minus its right border.
	inner := m.sidebarW
	if m.sidebarShown && inner > 1 {
		inner--
	}
	m.list.SetSize(inner, m.bodyH)

	m.vpW = m.mainW
	m.vpH = h - 1 - 2 - 1 - 3 - 1
	if m.vpH < 3 {
		m.vpH = 3
	}
	m.viewport.Width = m.vpW
	m.viewport.Height = m.vpH

	// Composer: bordered box; textinput width excludes border + prompt.
	m.input.Width = m.mainW - 6
	if m.input.Width < 10 {
		m.input.Width = 10
	}
	m.help.Width = w
	if m.vpW != m.renderedWidth {
		m.renderSig = "" // force re-render at new width
	}
}

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	m.ensureInit()
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
		m.applySize()
		m.refreshViewport(false)
	case tickMsg:
		cmd := tea.Tick(200*time.Millisecond, func(t time.Time) tea.Msg { return tickMsg(t) })
		var cmds []tea.Cmd
		cmds = append(cmds, cmd)
		// Drain realtime channels (non-blocking; tick is the drain pump).
		cmds = append(cmds, m.drainEvents()...)
		m.drainDisc()
		// Expire typing indicator.
		if m.typingUntil.IsZero() || time.Now().After(m.typingUntil) {
			m.typingUser = ""
		}
		// 2s poll fallback: every 10th tick, reload open conversation.
		m.pollCount++
		if m.pollCount%10 == 0 && m.open != nil {
			cmds = append(cmds, m.loadMsgs(m.open.ID))
		}
		return m, tea.Batch(cmds...)
	case convsMsg:
		m.convs = msg
		m.rebuildListItems()
		m.status = fmt.Sprintf("%d conversations — tab switch pane · ? help · ctrl+c quit", len(msg))
		if m.pendingOpen != "" {
			for i := range m.convs {
				if string(m.convs[i].ID) == m.pendingOpen {
					cv := m.convs[i]
					m.pendingOpen = ""
					m.listSelect(i)
					return m, m.openConversation(cv)
				}
			}
			m.status = "conversation not found: " + m.pendingOpen
			m.pendingOpen = ""
		}
	case msgsMsg:
		return m, m.onMsgsLoaded(msg)
	case sentMsg:
		m.status = fmt.Sprintf("sent (seq %d)", msg.seq)
		m.input.SetValue("")
		if m.open != nil {
			return m, m.loadMsgs(m.open.ID)
		}
	case errMsg:
		m.err = msg.Error()
		m.status = "error: " + m.err
	case codeResultMsg:
		if msg.ok {
			if m.v != nil {
				_ = m.v.Set("roomkey:"+string(msg.convID), base64.StdEncoding.EncodeToString(msg.key))
			}
			m.status = "Room unlocked"
			m.setFocus(focusChat)
			m.applySize()
			if m.open != nil {
				return m, m.loadMsgs(m.open.ID)
			}
			return m, nil
		}
		m.status = "Wrong room code — try again"
		return m, nil
	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func (m *model) listSelect(i int) {
	m.list.Select(i)
	m.cursor = i
}

// onMsgsLoaded merges a (re)loaded history into m.msgs, deduping by ID so
// the poll fallback and realtime appends never double-render a message.
func (m *model) onMsgsLoaded(incoming []core.Message) tea.Cmd {
	if m.open == nil {
		m.msgs = incoming
		m.refreshViewport(true)
		return nil
	}
	seen := map[core.MessageID]bool{}
	merged := make([]core.Message, 0, len(m.msgs)+len(incoming))
	for _, msg := range append(append([]core.Message{}, m.msgs...), incoming...) {
		if msg.ConversationID != "" && msg.ConversationID != m.open.ID {
			continue
		}
		if msg.ID != "" {
			if seen[msg.ID] {
				continue
			}
			seen[msg.ID] = true
		}
		merged = append(merged, msg)
	}
	// Incoming is a fresh authoritative page for the open conv when it
	// covers more than we had; otherwise the merge above is the union.
	if len(incoming) > len(merged) {
		merged = incoming
	}
	sort.SliceStable(merged, func(i, j int) bool {
		if merged[i].Seq != merged[j].Seq {
			return merged[i].Seq < merged[j].Seq
		}
		return merged[i].CreatedAt.Before(merged[j].CreatedAt)
	})
	m.msgs = merged
	if len(merged) > 0 {
		last := merged[len(merged)-1]
		m.previews[m.open.ID] = snippet(displayBody(m.v, m.cfg, m.open.ID, last.Body, last.Encrypted, last.WrappedKeys), 40)
		delete(m.unread, m.open.ID)
		m.rebuildListItems()
		m.refreshViewport(true)
		return m.markReadCmd(m.open.ID, last.Seq)
	}
	m.refreshViewport(true)
	return nil
}

// upsertMsg inserts/replaces one realtime message in the open view.
func (m *model) upsertMsg(incoming core.Message) {
	for i, msg := range m.msgs {
		if msg.ID != "" && msg.ID == incoming.ID {
			m.msgs[i] = incoming
			return
		}
	}
	m.msgs = append(m.msgs, incoming)
	sort.SliceStable(m.msgs, func(i, j int) bool { return m.msgs[i].Seq < m.msgs[j].Seq })
}

func (m *model) drainEvents() []tea.Cmd {
	var cmds []tea.Cmd
	for {
		select {
		case ev := <-m.events:
			m.conn = connConnected
			cmds = append(cmds, m.handleEvent(ev)...)
		default:
			return cmds
		}
	}
}

func (m *model) drainDisc() {
	select {
	case err := <-m.disc:
		m.conn = connReconnecting
		if err != nil {
			m.status = "reconnecting… (" + err.Error() + ")"
		}
	default:
	}
}

func (m *model) handleEvent(ev core.Event) []tea.Cmd {
	var cmds []tea.Cmd
	switch ev.Type {
	case "message.created", "message.updated", "message.deleted":
		if ev.Message == nil {
			return nil
		}
		msg := *ev.Message
		convID := msg.ConversationID
		if convID == "" {
			convID = ev.ConversationID
		}
		if m.open != nil && convID == m.open.ID {
			m.upsertMsg(msg)
			m.refreshViewport(true)
			if msg.Seq != 0 {
				cmds = append(cmds, m.markReadCmd(convID, msg.Seq))
			}
		} else {
			if m.cfg == nil || msg.SenderID != m.cfg.UserID {
				m.unread[convID]++
			}
			m.previews[convID] = snippet(displayBody(m.v, m.cfg, convID, msg.Body, msg.Encrypted, msg.WrappedKeys), 40)
			m.rebuildListItems()
		}
	case "typing":
		if m.cfg == nil || ev.UserID != m.cfg.UserID {
			m.typingUser = string(ev.UserID)
			m.typingUntil = time.Now().Add(3 * time.Second)
		}
	case "presence":
		m.conn = connConnected
	}
	return cmds
}

func (m *model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	m.ensureInit()
	// Ctrl+C always quits — even while the list filter input is active.
	if msg.String() == "ctrl+c" {
		m.quit = true
		if m.cancelSync != nil {
			m.cancelSync()
		}
		return m, tea.Quit
	}
	// Help overlay: any key closes it.
	if m.showHelp {
		m.showHelp = false
		return m, nil
	}
	// While filtering, every key belongs to the list's filter input
	// (bubbles handles esc/enter acceptance there).
	if m.state == focusSidebar && m.list.FilteringEnabled() && m.list.FilterState() == list.Filtering {
		updated, cmd := m.list.Update(msg)
		m.list = updated
		m.cursor = m.list.Index()
		return m, cmd
	}

	if m.state == focusCodePrompt {
		switch msg.String() {
		case "esc":
			m.open = nil
			m.codeInput.SetValue("")
			m.setFocus(focusSidebar)
			m.applySize()
			m.refreshViewport(false)
			return m, nil
		case "enter":
			code := m.codeInput.Value()
			m.codeInput.SetValue("")
			if m.open == nil {
				return m, nil
			}
			conv := *m.open
			return m, func() tea.Msg {
				key, derr := cryptoeng.DeriveRoomKey(code, conv.CodeSalt)
				if derr != nil {
					return codeResultMsg{convID: conv.ID, err: derr}
				}
				ok := true
				if msgs, lerr := m.c.ListMessages(m.ctx, conv.ID, 0, 5); lerr == nil {
					for _, mm := range msgs {
						if mm.Encrypted {
							if _, derr := cryptoeng.DecryptWithRoomKey(key, mm.Body); derr != nil {
								ok = false
							}
							break
						}
					}
				}
				return codeResultMsg{ok: ok, convID: conv.ID, key: key}
			}
		}
		updated, cmd := m.codeInput.Update(msg)
		m.codeInput = updated
		return m, cmd
	}

	switch msg.String() {
	case "tab":
		if m.state == focusSidebar {
			m.setFocus(focusChat)
		} else {
			m.setFocus(focusSidebar)
		}
		m.applySize()
		m.refreshViewport(false)
		return m, nil
	case "?":
		// In chat with text started, '?' is message text, not help.
		if m.state == focusChat && m.input.Value() != "" {
			break
		}
		m.showHelp = true
		return m, nil
	}

	if m.state == focusSidebar {
		switch msg.String() {
		case "enter":
			if sel, ok := m.list.SelectedItem().(convItem); ok {
				return m, m.openConversation(sel.conv)
			}
			if len(m.convs) > 0 {
				idx := clampInt(m.cursor, 0, len(m.convs)-1)
				return m, m.openConversation(m.convs[idx])
			}
			return m, nil
		default:
			updated, cmd := m.list.Update(msg)
			m.list = updated
			m.cursor = m.list.Index()
			return m, cmd
		}
	}

	// Chat focus.
	switch msg.String() {
	case "esc":
		m.setFocus(focusSidebar)
		m.applySize()
		m.refreshViewport(false)
		return m, nil
	case "pgup", "pgdown", "up", "down":
		updated, cmd := m.viewport.Update(msg)
		m.viewport = updated
		return m, cmd
	case "enter":
		text := strings.TrimSpace(m.input.Value())
		if text == "" || m.open == nil {
			return m, nil
		}
		conv := *m.open
		m.input.SetValue("")
		return m, func() tea.Msg {
			sent, err := sendTextMaybeEncrypted(m.ctx, m.c, m.cfg, m.v, conv, text)
			if err != nil {
				return errMsg(err)
			}
			return sentMsg{seq: sent.Seq}
		}
	}

	before := m.input.Value()
	updated, cmd := m.input.Update(msg)
	m.input = updated
	// Throttled typing notification on text change (2s, ignore errors).
	if m.input.Value() != before && m.open != nil && time.Since(m.lastTyping) > 2*time.Second {
		m.lastTyping = time.Now()
		convID := m.open.ID
		c := m.c
		ctx := m.ctx
		return m, tea.Batch(cmd, func() tea.Msg {
			_ = c.SendTyping(ctx, convID) // best-effort indicator
			return nil
		})
	}
	return m, cmd
}

func (m *model) setFocus(f uiState) {
	m.state = f
	m.input.Blur()
	m.codeInput.Blur()
	switch f {
	case focusChat:
		m.input.Focus()
	case focusCodePrompt:
		m.codeInput.Focus()
	}
	m.help.ShowAll = false
}

// hasRoomKey reports whether a derived room key is cached in the vault.
func (m *model) hasRoomKey(convID core.ConversationID) bool {
	if m.v == nil {
		return false
	}
	kb64, err := m.v.Get("roomkey:" + string(convID))
	if err != nil {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(kb64)
	return err == nil && len(raw) == 32
}

// openConversation switches the main pane to cv, clears its unread badge
// and loads history. Returns the load command.
func (m *model) openConversation(cv core.Conversation) tea.Cmd {
	if cv.CodeProtected && !m.hasRoomKey(cv.ID) {
		m.open = &cv
		m.codeInput.SetValue("")
		m.setFocus(focusCodePrompt)
		m.status = "Enter the room code to unlock " + convLabel(cv, m.cfg)
		m.applySize()
		return m.codeInput.Focus()
	}
	m.open = &cv
	m.msgs = nil
	delete(m.unread, cv.ID)
	m.rebuildListItems()
	m.setFocus(focusChat)
	m.applySize()
	m.refreshViewport(false)
	return m.loadMsgs(cv.ID)
}

// refreshViewport re-renders messages into the viewport at current width.
func (m *model) refreshViewport(gotoBottom bool) {
	if !m.inited {
		return
	}
	m.renderedWidth = m.vpW
	m.viewport.SetContent(m.renderMessages(m.msgs, m.vpW))
	if gotoBottom {
		m.viewport.GotoBottom()
	}
	m.renderSig = m.messagesSig()
}

func (m *model) messagesSig() string {
	last := ""
	if len(m.msgs) > 0 {
		last = fmt.Sprintf("%s/%d", m.msgs[len(m.msgs)-1].ID, m.msgs[len(m.msgs)-1].Seq)
	}
	return fmt.Sprintf("%d|%s|%d", len(m.msgs), last, m.vpW)
}

// maybeRefreshViewport re-renders when msgs/width changed behind our back
// (e.g. tests assigning m.msgs directly) without resetting scroll otherwise.
func (m *model) maybeRefreshViewport() {
	if m.messagesSig() != m.renderSig {
		atBottom := m.viewport.AtBottom()
		m.refreshViewport(atBottom)
	}
}

func (m *model) View() string {
	m.ensureInit()
	m.applySize()
	w, h := m.w, m.h
	if w <= 0 {
		w = 80
	}
	if h <= 0 {
		h = 24
	}
	// Tiny-terminal fallback: simple single-column text.
	if w < 20 || h < 8 {
		var b strings.Builder
		b.WriteString(titleStyle.Render("◆ Ciphy") + "\n")
		if m.open != nil {
			b.WriteString(convLabel(*m.open, m.cfg) + "\n")
		}
		b.WriteString(dimStyle.Render(m.status) + "\n")
		b.WriteString("> " + m.input.Value())
		return truncate(b.String(), w*3)
	}

	m.maybeRefreshViewport()

	header := m.headerView(w)
	footer := m.footerView(w)

	var body string
	if m.showHelp {
		body = m.helpOverlayView(w)
	} else {
		body = m.bodyView()
	}
	return lipgloss.JoinVertical(lipgloss.Left, header, body, footer)
}

func (m *model) headerView(w int) string {
	left := titleStyle.Render("◆ Ciphy")
	if m.cfg != nil && m.cfg.Username != "" {
		left += " @" + m.cfg.Username
	}
	host := ""
	if m.c != nil {
		host = m.c.BaseURL()
	} else if m.cfg != nil {
		host = m.cfg.ServerURL
	}
	if host != "" {
		left += dimStyle.Render(" · " + host)
	}
	clock := time.Now().Format("15:04")
	right := m.conn.label() + " " + dimStyle.Render(clock)
	pad := w - lipgloss.Width(left) - lipgloss.Width(right)
	if pad < 1 {
		pad = 1
	}
	line := left + strings.Repeat(" ", pad) + right
	if lipgloss.Width(line) > w {
		line = truncate(line, w)
	}
	return line
}

func (m *model) footerView(w int) string {
	var bindings []key.Binding
	if m.state == focusChat {
		bindings = []key.Binding{bindTypeHint, bindSend, bindScroll, bindTab, bindBack, bindHelp, bindQuit}
	} else {
		bindings = []key.Binding{bindNavUp, bindOpen, bindFilter, bindTab, bindHelp, bindQuit}
	}
	s := m.help.ShortHelpView(bindings)
	if m.err != "" {
		s = errStyle.Render("! "+truncate(m.err, 40)) + "  " + s
	} else if m.status != "" && m.state == focusSidebar {
		// Status rides in the footer only when there is room/need; the
		// conversation header carries it in chat focus.
		s = dimStyle.Render(truncate(m.status, 40)) + "  " + s
	}
	if lipgloss.Width(s) > w {
		s = truncate(s, w)
	}
	return s
}

func (m *model) helpOverlayView(w int) string {
	groups := [][]key.Binding{
		{bindNavUp, bindOpen, bindFilter},
		{bindSend, bindScroll, bindTab, bindBack},
		{bindHelp, bindQuit},
	}
	content := m.help.FullHelpView(groups)
	lines := []string{
		titleStyle.Render("Ciphy — keys"),
		"",
		content,
		"",
		dimStyle.Render("(press any key to close)"),
	}
	box := helpBoxStyle.Render(strings.Join(lines, "\n"))
	availW := w - 2
	if availW < 20 {
		availW = 20
	}
	return lipgloss.Place(availW, m.bodyH, lipgloss.Center, lipgloss.Center, box)
}

func (m *model) bodyView() string {
	main := m.mainPaneView()
	if !m.sidebarShown {
		return main
	}
	sidebarStyle := lipgloss.NewStyle().
		Width(m.sidebarW).
		Height(m.bodyH).
		Border(lipgloss.NormalBorder(), false, true, false, false).
		BorderForeground(colBorderDim)
	sidebar := sidebarStyle.Render(m.list.View())
	return lipgloss.JoinHorizontal(lipgloss.Top, sidebar, main)
}

func (m *model) mainPaneView() string {
	parts := []string{m.conversationHeaderView(), m.viewport.View(), m.typingView(), m.composerView()}
	return lipgloss.JoinVertical(lipgloss.Left, parts...)
}

func (m *model) conversationHeaderView() string {
	name := "No conversation open"
	detail := "tab · enter opens the selected conversation"
	if m.open != nil {
		name = titleStyle.Render(convLabel(*m.open, m.cfg))
		pinned := 0
		for _, msg := range m.msgs {
			if msg.Pinned {
				pinned++
			}
		}
		tags := ""
		if m.open.E2EE {
			tags += " [E2EE]"
		}
		detail = fmt.Sprintf("%s · %d members · %d pinned%s", m.open.Kind, len(m.open.Members), pinned, tags)
	}
	line1 := name
	if m.open != nil {
		line1 += dimStyle.Render("  " + m.open.Kind)
		if m.open.E2EE {
			line1 += dimStyle.Render(" · [E2EE]")
		}
	}
	line2 := dimStyle.Render(detail)
	if m.err != "" {
		line2 = errStyle.Render("! " + truncate(m.err, maxInt(10, m.mainW-4)))
	} else if m.status != "" && m.state == focusChat {
		line2 = dimStyle.Render(truncate(m.status, maxInt(10, m.mainW-4)))
	}
	return line1 + "\n" + line2
}

func (m *model) typingView() string {
	if m.typingUser != "" && !m.typingUntil.IsZero() && time.Now().Before(m.typingUntil) {
		return lipgloss.NewStyle().Italic(true).Foreground(colDim).Render(m.typingUser + " is typing…")
	}
	return ""
}

func (m *model) composerView() string {
	if m.state == focusCodePrompt {
		innerW := m.mainW - 2
		if innerW < 10 {
			innerW = 10
		}
		return composerFocusedStyle.Width(innerW).Render(m.codeInput.View())
	}
	style := composerBlurredStyle
	if m.state == focusChat {
		style = composerFocusedStyle
	}
	innerW := m.mainW - 2
	if innerW < 10 {
		innerW = 10
	}
	if m.open != nil {
		placeholder := fmt.Sprintf("Message %s…  (enter ↵ send · tab panes)", convLabel(*m.open, m.cfg))
		m.input.Placeholder = placeholder
	}
	return style.Width(innerW).Render(m.input.View())
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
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
