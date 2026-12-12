package transport

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// ProbeResult is one candidate's health probe outcome.
type ProbeResult struct {
	Name   string       `json:"name"`
	Health HealthStatus `json:"health"`
}

// hysteresisProbes is the number of consecutive Select calls a challenger
// must beat the current transport's latency by more than 3x
// (latency < currentLatency/3) before Manager switches away from a healthy
// current transport.
const hysteresisProbes = 3

// Manager selects among candidate transports using Health probes. Ordering
// is by the user's priority list first, then latency. Selection is sticky
// (anti-flap): a healthy current transport is kept unless it becomes
// unhealthy (switch immediately) or a challenger sustains a >3x latency win
// for hysteresisProbes consecutive Select calls. All methods are safe for
// concurrent use; Select calls are serialized so the hysteresis streak is
// well defined.
type Manager struct {
	mu       sync.Mutex // guards current, currentLatency, challenger, challengerStreak
	selectMu sync.Mutex // serializes Select

	reg      *Registry
	priority []string
	rank     map[string]int // name -> index in priority (first occurrence wins)

	current          string
	currentLatency   time.Duration
	challenger       string
	challengerStreak int
}

// NewManager returns a Manager over reg. priority lists transport names in
// descending user preference; unlisted transports rank below all listed
// ones and are then ordered by latency. A nil reg or empty priority is
// allowed (every probe then just falls back to latency/name order, or
// reports not-registered for a nil reg).
func NewManager(reg *Registry, priority []string) *Manager {
	m := &Manager{
		reg:      reg,
		priority: append([]string(nil), priority...),
		rank:     make(map[string]int, len(priority)),
	}
	for i, name := range priority {
		if _, seen := m.rank[name]; !seen {
			m.rank[name] = i
		}
	}
	return m
}

// rankOf returns the priority rank of name (len(priority) if unlisted).
// rank is immutable after NewManager, so it needs no lock.
func (m *Manager) rankOf(name string) int {
	if r, ok := m.rank[name]; ok {
		return r
	}
	return len(m.priority)
}

// sortProbes orders probe results best-first: healthy before unhealthy,
// then priority rank, then latency, then name (stable tie-break).
func (m *Manager) sortProbes(probes []ProbeResult) {
	sort.SliceStable(probes, func(i, j int) bool {
		a, b := probes[i], probes[j]
		if a.Health.Healthy != b.Health.Healthy {
			return a.Health.Healthy
		}
		if ra, rb := m.rankOf(a.Name), m.rankOf(b.Name); ra != rb {
			return ra < rb
		}
		if a.Health.Latency != b.Health.Latency {
			return a.Health.Latency < b.Health.Latency
		}
		return a.Name < b.Name
	})
}

// probeAll probes every candidate in candidates (sequentially, in
// priority/name order, so transports never see concurrent Health calls from
// the Manager) and returns the results best-first. Unregistered candidates
// report Healthy=false.
func (m *Manager) probeAll(ctx context.Context, candidates map[string]Endpoint) []ProbeResult {
	names := make([]string, 0, len(candidates))
	for name := range candidates {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		if ra, rb := m.rankOf(names[i]), m.rankOf(names[j]); ra != rb {
			return ra < rb
		}
		return names[i] < names[j]
	})

	probes := make([]ProbeResult, 0, len(names))
	for _, name := range names {
		var t Transport
		var ok bool
		if m.reg != nil {
			t, ok = m.reg.Get(name)
		}
		if !ok {
			probes = append(probes, ProbeResult{
				Name: name,
				Health: HealthStatus{
					Healthy:   false,
					Detail:    fmt.Sprintf("%s: transport not registered", name),
					CheckedAt: time.Now().UTC(),
				},
			})
			continue
		}
		h := t.Health(ctx)
		if h.CheckedAt.IsZero() {
			h.CheckedAt = time.Now().UTC()
		}
		probes = append(probes, ProbeResult{Name: name, Health: h})
	}
	m.sortProbes(probes)
	return probes
}

// HealthAll probes every candidate transport and returns the results
// best-first (see sortProbes).
func (m *Manager) HealthAll(ctx context.Context, candidates map[string]Endpoint) []ProbeResult {
	if ctx == nil {
		ctx = context.Background()
	}
	return m.probeAll(ctx, candidates)
}

// CurrentTransport returns the name of the transport most recently selected
// by Select, or "" if none has been selected (or the last selection failed
// with no healthy candidate).
func (m *Manager) CurrentTransport() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.current
}

// Select probes the candidates, picks a healthy transport (priority order,
// then latency; sticky with hysteresis as documented on Manager), connects
// to it at candidates[name], records it as current, and returns its name
// and live connection. If the chosen transport fails to connect, the next
// healthy candidates are tried in order. It returns an error if no
// candidate is healthy or every healthy candidate fails to connect.
func (m *Manager) Select(ctx context.Context, candidates map[string]Endpoint) (string, Connection, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	m.selectMu.Lock()
	defer m.selectMu.Unlock()

	probes := m.probeAll(ctx, candidates)

	healthy := make([]ProbeResult, 0, len(probes))
	byName := make(map[string]ProbeResult, len(probes))
	for _, p := range probes {
		byName[p.Name] = p
		if p.Health.Healthy {
			healthy = append(healthy, p)
		}
	}

	// Decide the chosen transport, applying hysteresis, and record the
	// decision (including the challenger streak) under mu.
	m.mu.Lock()
	current := m.current
	curProbe, curKnown := byName[current]
	curHealthy := current != "" && curKnown && curProbe.Health.Healthy

	chosen := ""
	if len(healthy) > 0 {
		best := healthy[0]
		switch {
		case !curHealthy:
			// No (known-)healthy current: switch immediately.
			chosen = best.Name
			m.current = best.Name
			m.currentLatency = best.Health.Latency
			m.challenger = ""
			m.challengerStreak = 0
		case best.Name == current:
			chosen = current
			m.currentLatency = curProbe.Health.Latency
			m.challenger = ""
			m.challengerStreak = 0
		case best.Health.Latency < curProbe.Health.Latency/3:
			// Challenger qualifies this call; only switch on the
			// hysteresisProbes-th consecutive qualifying call.
			if m.challenger == best.Name {
				m.challengerStreak++
			} else {
				m.challenger = best.Name
				m.challengerStreak = 1
			}
			m.currentLatency = curProbe.Health.Latency
			if m.challengerStreak >= hysteresisProbes {
				chosen = best.Name
				m.current = best.Name
				m.currentLatency = best.Health.Latency
				m.challenger = ""
				m.challengerStreak = 0
			} else {
				chosen = current
			}
		default:
			// Current is healthy and no challenger qualifies: keep it.
			chosen = current
			m.currentLatency = curProbe.Health.Latency
			m.challenger = ""
			m.challengerStreak = 0
		}
	}
	m.mu.Unlock()

	if len(healthy) == 0 {
		m.mu.Lock()
		if current != "" && !curHealthy {
			m.current = ""
			m.currentLatency = 0
			m.challenger = ""
			m.challengerStreak = 0
		}
		m.mu.Unlock()
		names := make([]string, 0, len(probes))
		for _, p := range probes {
			names = append(names, p.Name)
		}
		return "", nil, fmt.Errorf("transport: no healthy transport among %d candidate(s) [%s]", len(candidates), strings.Join(names, ", "))
	}

	// Try the chosen transport first, then the remaining healthy ones in
	// order, until one connects.
	attempts := make([]string, 0, len(healthy))
	attempts = append(attempts, chosen)
	for _, p := range healthy {
		if p.Name != chosen {
			attempts = append(attempts, p.Name)
		}
	}

	var errs []error
	for _, name := range attempts {
		t, ok := m.reg.Get(name)
		if !ok {
			errs = append(errs, fmt.Errorf("%s: transport not registered", name))
			continue
		}
		conn, err := t.Connect(ctx, candidates[name])
		if err == nil && conn != nil {
			if name != chosen {
				// Fallback succeeded: it is the new current and any
				// hysteresis streak is moot.
				m.mu.Lock()
				m.current = name
				m.currentLatency = byName[name].Health.Latency
				m.challenger = ""
				m.challengerStreak = 0
				m.mu.Unlock()
			}
			return name, conn, nil
		}
		if err == nil {
			err = errors.New("transport returned a nil connection")
		}
		errs = append(errs, fmt.Errorf("%s: %w", name, err))
	}
	return "", nil, fmt.Errorf("transport: connect failed on all %d healthy candidate(s) (first choice %q): %w", len(attempts), chosen, errors.Join(errs...))
}

// Diagnose returns a human-readable report: the current transport, then one
// line per probed candidate with its health and capability status, plus any
// registered transports that had no candidate endpoint (not probed), and a
// summary line.
func (m *Manager) Diagnose(ctx context.Context, candidates map[string]Endpoint) string {
	if ctx == nil {
		ctx = context.Background()
	}
	probes := m.probeAll(ctx, candidates)

	var b strings.Builder
	current := m.CurrentTransport()
	if current == "" {
		current = "(none)"
	}
	fmt.Fprintf(&b, "Transport diagnosis (current: %s)\n", current)

	healthyCount := 0
	probed := make(map[string]bool, len(probes))
	for _, p := range probes {
		probed[p.Name] = true
		if p.Health.Healthy {
			healthyCount++
		}
		line := fmt.Sprintf("- %s: healthy=%t latency=%s", p.Name, p.Health.Healthy, p.Health.Latency)
		if p.Health.Detail != "" {
			line += fmt.Sprintf(" detail=%q", p.Health.Detail)
		}
		if !p.Health.CheckedAt.IsZero() {
			line += fmt.Sprintf(" checked_at=%s", p.Health.CheckedAt.Format(time.RFC3339))
		}
		if cap, ok := CapabilityFor(p.Name); ok {
			line += fmt.Sprintf(" capability=%s", cap.Status)
			if cap.Tested != "" {
				line += fmt.Sprintf(" tested=%q", cap.Tested)
			}
			if len(cap.Limitations) > 0 {
				line += fmt.Sprintf(" limitations=%q", strings.Join(cap.Limitations, "; "))
			}
		} else {
			line += " capability=unknown"
		}
		if p.Name == m.CurrentTransport() {
			line += " current"
		}
		b.WriteString(line + "\n")
	}

	registered := 0
	if m.reg != nil {
		for _, name := range m.reg.Names() {
			registered++
			if probed[name] {
				continue
			}
			line := fmt.Sprintf("- %s: not probed (no candidate endpoint supplied)", name)
			if cap, ok := CapabilityFor(name); ok {
				line += fmt.Sprintf(" capability=%s", cap.Status)
			} else {
				line += " capability=unknown"
			}
			b.WriteString(line + "\n")
		}
	}

	fmt.Fprintf(&b, "Summary: %d/%d probed transport(s) healthy, %d registered transport(s) total\n", healthyCount, len(probes), registered)
	return b.String()
}
