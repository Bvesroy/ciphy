// Package observability provides Ciphy's logging, metrics, health, and
// request-correlation primitives using only the standard library.
//
// # Logging
//
// NewLogger returns a structured *slog.Logger emitting JSON or text, with
// a service=ciphy attribute on every record:
//
//	logger := observability.NewLogger(os.Stdout, true) // JSON in production
//	logger.Info("listening", "addr", ":8080")
//
// # Metrics
//
// Metrics is a concurrency-safe, hand-rolled Prometheus registry (no
// Prometheus dependency). Counters are messages_total, files_total,
// auth_total{result}, http_requests_total{method,path,status}, a
// ws_connections gauge, and an http_request_duration_seconds histogram fed
// by ObserveLatency. Handler serves the Prometheus text exposition
// (version 0.0.4) at /metrics and 404s any other path, so it is safe to
// mount either at "/metrics" or at "/".
//
// # Health
//
// Health is the JSON health payload. CheckStore pings any Pingable
// (PingContext(ctx) error) — *sql.DB satisfies it directly — and reports
// status "ok" or "degraded". HealthHandler serves Health as JSON with 200
// when ok and 503 when degraded.
//
// # Request IDs
//
// WithRequestID stamps a crypto/rand hex ID (or a valid inbound
// X-Request-Id) into the request context and response header;
// RequestIDFrom retrieves it. LoggerWithRequestID attaches it to log lines.
//
// # Integration snippet (server agent)
//
//	log := observability.NewLogger(os.Stdout, true)
//	metrics := observability.NewMetrics()
//	mux := http.NewServeMux()
//	mux.Handle("/metrics", metrics.Handler())
//	mux.Handle("/health", observability.NewHealthHandler(version, db)) // db: *sql.DB or any Pingable adapter over the store
//	mux.Handle("/", appHandler)
//	root := observability.WithRequestID(metrics.Middleware(mux))
//
//	// In handlers / the WS hub:
//	metrics.IncMessage()
//	metrics.IncAuth("success") // or "failure"
//	metrics.IncFile()
//	metrics.IncWSConnection()
//	defer metrics.DecWSConnection()
//
// A store without PingContext needs a tiny adapter in server code:
//
//	type pinger struct{ db *sql.DB }
//	func (p pinger) PingContext(ctx context.Context) error { return p.db.PingContext(ctx) }
package observability

import (
	"bufio"
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------------------------------------------------------------------------
// Logger
// ---------------------------------------------------------------------------

// NewLogger returns a structured logger writing to w. When json is true a
// JSON handler is used, otherwise a text handler. Every record carries
// service=ciphy. A nil w discards to os.Stderr (never a panic).
func NewLogger(w io.Writer, json bool) *slog.Logger {
	return NewLoggerWithLevel(w, json, slog.LevelInfo)
}

// NewLoggerWithLevel is NewLogger with an explicit minimum level.
func NewLoggerWithLevel(w io.Writer, json bool, level slog.Level) *slog.Logger {
	if w == nil {
		w = os.Stderr
	}
	opts := &slog.HandlerOptions{Level: level}
	var h slog.Handler
	if json {
		h = slog.NewJSONHandler(w, opts)
	} else {
		h = slog.NewTextHandler(w, opts)
	}
	return slog.New(h).With("service", "ciphy")
}

// ---------------------------------------------------------------------------
// Metrics
// ---------------------------------------------------------------------------

// latencyBuckets are the finite http_request_duration_seconds bucket bounds
// (seconds). The +Inf bucket is derived from the total count at render time.
var latencyBuckets = [...]float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// reservedMetricNames cannot be used through the generic Inc/Add surface
// because they are labelled series (or the histogram) with their own APIs.
var reservedMetricNames = map[string]bool{
	"auth_total":                          true,
	"http_requests_total":                 true,
	"http_request_duration_seconds":       true,
	"http_request_duration_seconds_sum":   true,
	"http_request_duration_seconds_count": true,
}

type httpKey struct{ method, path, status string }

// Metrics is a concurrency-safe metrics registry. The zero value is usable;
// NewMetrics is preferred. A Metrics must not be copied after first use.
type Metrics struct {
	messages atomic.Int64
	files    atomic.Int64
	ws       atomic.Int64

	latencyCount   atomic.Int64
	latencySumNs   atomic.Int64
	latencyBuckets [len(latencyBuckets)]atomic.Int64

	mu      sync.Mutex
	auth    map[string]int64
	httpReq map[httpKey]int64
	generic map[string]int64
}

// NewMetrics returns an empty Metrics registry.
func NewMetrics() *Metrics {
	return &Metrics{
		auth:    make(map[string]int64),
		httpReq: make(map[httpKey]int64),
		generic: make(map[string]int64),
	}
}

func (m *Metrics) ensureLocked() {
	if m.auth == nil {
		m.auth = make(map[string]int64)
	}
	if m.httpReq == nil {
		m.httpReq = make(map[httpKey]int64)
	}
	if m.generic == nil {
		m.generic = make(map[string]int64)
	}
}

// --- messages ---

// IncMessage records one message. AddMessage records delta messages
// (delta <= 0 is a no-op: counters never decrease).
func (m *Metrics) IncMessage()  { m.AddMessage(1) }
func (m *Metrics) IncMessages() { m.IncMessage() }
func (m *Metrics) AddMessage(delta int64) {
	if m == nil || delta <= 0 {
		return
	}
	m.messages.Add(delta)
}
func (m *Metrics) AddMessages(delta int64) { m.AddMessage(delta) }

// MessagesTotal returns the current messages_total value.
func (m *Metrics) MessagesTotal() int64 {
	if m == nil {
		return 0
	}
	return m.messages.Load()
}

// --- files ---

// IncFile records one file. AddFile records delta files (delta <= 0 is a no-op).
func (m *Metrics) IncFile()  { m.AddFile(1) }
func (m *Metrics) IncFiles() { m.IncFile() }
func (m *Metrics) AddFile(delta int64) {
	if m == nil || delta <= 0 {
		return
	}
	m.files.Add(delta)
}
func (m *Metrics) AddFiles(delta int64) { m.AddFile(delta) }

// FilesTotal returns the current files_total value.
func (m *Metrics) FilesTotal() int64 {
	if m == nil {
		return 0
	}
	return m.files.Load()
}

// --- auth ---

func normAuthResult(result string) string {
	result = strings.TrimSpace(result)
	if result == "" {
		return "unknown"
	}
	return result
}

// IncAuth records one auth attempt with the given result label, e.g.
// "success" or "failure". RecordAuth is an alias.
func (m *Metrics) IncAuth(result string)    { m.AddAuth(result, 1) }
func (m *Metrics) RecordAuth(result string) { m.IncAuth(result) }

// AddAuth adds delta to auth_total{result="..."}. delta < 0 is a no-op.
func (m *Metrics) AddAuth(result string, delta int64) {
	if m == nil || delta < 0 {
		return
	}
	result = normAuthResult(result)
	m.mu.Lock()
	m.ensureLocked()
	m.auth[result] += delta
	m.mu.Unlock()
}

// AuthTotal returns auth_total{result="..."}.
func (m *Metrics) AuthTotal(result string) int64 {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.auth[normAuthResult(result)]
}

// --- WebSocket connections gauge ---

// IncWSConnection registers one newly-opened WebSocket connection.
// DecWSConnection registers one closed connection; the gauge never goes
// below zero. AddWSConnections applies a signed delta (clamped at zero).
// SetWSConnections sets the gauge outright (clamped at zero).
func (m *Metrics) IncWSConnection()  { m.AddWSConnections(1) }
func (m *Metrics) IncWSConnections() { m.IncWSConnection() }
func (m *Metrics) DecWSConnection()  { m.AddWSConnections(-1) }
func (m *Metrics) DecWSConnections() { m.DecWSConnection() }

func (m *Metrics) AddWSConnections(delta int64) {
	if m == nil || delta == 0 {
		return
	}
	for {
		cur := m.ws.Load()
		next := cur + delta
		if next < 0 {
			next = 0
		}
		if m.ws.CompareAndSwap(cur, next) {
			return
		}
	}
}

func (m *Metrics) SetWSConnections(n int64) {
	if m == nil {
		return
	}
	if n < 0 {
		n = 0
	}
	m.ws.Store(n)
}

// WSConnections returns the current ws_connections gauge value.
func (m *Metrics) WSConnections() int64 {
	if m == nil {
		return 0
	}
	return m.ws.Load()
}

// --- HTTP requests ---

func normMethod(method string) string {
	method = strings.TrimSpace(method)
	if method == "" {
		return "UNKNOWN"
	}
	return method
}

func stripQuery(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	return p
}

func normPath(path string) string {
	path = stripQuery(strings.TrimSpace(path))
	if path == "" {
		return "/"
	}
	return path
}

func normStatus(status int) string {
	if status == 0 {
		status = http.StatusOK
	}
	return strconv.Itoa(status)
}

func (m *Metrics) httpKey(method, path string, status int) httpKey {
	return httpKey{method: normMethod(method), path: normPath(path), status: normStatus(status)}
}

// IncHTTPRequest records one HTTP request in
// http_requests_total{method,path,status}. The path is recorded verbatim
// (minus any query string): pass a route template such as
// "/conversations/{id}" — or SimplifyPath(rawPath) — to bound cardinality,
// as Middleware does automatically. status 0 means 200. RecordHTTPRequest
// is an alias.
func (m *Metrics) IncHTTPRequest(method, path string, status int) {
	m.AddHTTPRequest(method, path, status, 1)
}
func (m *Metrics) RecordHTTPRequest(method, path string, status int) {
	m.IncHTTPRequest(method, path, status)
}

// AddHTTPRequest adds delta to one http_requests_total series. delta < 0 is
// a no-op.
func (m *Metrics) AddHTTPRequest(method, path string, status int, delta int64) {
	if m == nil || delta < 0 {
		return
	}
	k := m.httpKey(method, path, status)
	m.mu.Lock()
	m.ensureLocked()
	m.httpReq[k] += delta
	m.mu.Unlock()
}

// ObserveHTTPRequest records one HTTP request and its latency.
func (m *Metrics) ObserveHTTPRequest(method, path string, status int, d time.Duration) {
	m.IncHTTPRequest(method, path, status)
	m.ObserveLatency(d)
}

// HTTPRequestsTotal returns http_requests_total{method,path,status} for the
// given (verbatim, query-stripped) path.
func (m *Metrics) HTTPRequestsTotal(method, path string, status int) int64 {
	if m == nil {
		return 0
	}
	k := m.httpKey(method, path, status)
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.httpReq[k]
}

// --- latency histogram ---

// ObserveLatency records one observation in the unlabelled
// http_request_duration_seconds histogram. Negative durations clamp to 0.
// RecordLatency is an alias.
func (m *Metrics) ObserveLatency(d time.Duration) {
	if m == nil {
		return
	}
	if d < 0 {
		d = 0
	}
	secs := d.Seconds()
	// First finite bucket whose bound is >= secs (non-cumulative store;
	// cumulative sums are computed at render time).
	for i, bound := range latencyBuckets {
		if secs <= bound {
			m.latencyBuckets[i].Add(1)
			break
		}
	}
	m.latencySumNs.Add(d.Nanoseconds())
	m.latencyCount.Add(1)
}
func (m *Metrics) RecordLatency(d time.Duration) { m.ObserveLatency(d) }

// LatencyCount returns the number of latency observations.
func (m *Metrics) LatencyCount() int64 {
	if m == nil {
		return 0
	}
	return m.latencyCount.Load()
}

// LatencySum returns the summed observed latency.
func (m *Metrics) LatencySum() time.Duration {
	if m == nil {
		return 0
	}
	return time.Duration(m.latencySumNs.Load())
}

// --- generic Inc/Add ---

func sanitizeMetricName(name string) string {
	name = strings.TrimSpace(name)
	var b strings.Builder
	for i, r := range name {
		switch {
		case r == '_' || r == ':' || ('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') || (i > 0 && '0' <= r && r <= '9'):
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	s := b.String()
	if s == "" {
		return ""
	}
	if '0' <= s[0] && s[0] <= '9' {
		s = "_" + s
	}
	return s
}

// Inc increments a named counter by one. Recognised names map to the
// built-in series ("messages_total", "files_total", "ws_connections");
// any other valid name becomes a generic counter rendered under that name
// (invalid characters are replaced with '_'). Labelled series
// (auth_total, http_requests_total) have their own methods — Inc on those
// names is a no-op so the exposition never gains a duplicate HELP block.
func (m *Metrics) Inc(name string) { m.Add(name, 1) }

// Add adds delta to a named counter; see Inc for name mapping. Counter
// deltas below zero clamp to a no-op (except ws_connections, which accepts
// signed deltas clamped at zero).
func (m *Metrics) Add(name string, delta int64) {
	if m == nil {
		return
	}
	switch strings.TrimSpace(name) {
	case "messages_total", "ciphy_messages_total", "message", "messages":
		m.AddMessage(delta)
		return
	case "files_total", "ciphy_files_total", "file", "files":
		m.AddFile(delta)
		return
	case "ws_connections", "ciphy_ws_connections":
		m.AddWSConnections(delta)
		return
	}
	name = sanitizeMetricName(name)
	if name == "" || reservedMetricNames[name] || delta < 0 {
		return
	}
	m.mu.Lock()
	m.ensureLocked()
	m.generic[name] += delta
	m.mu.Unlock()
}

// --- exposition ---

var labelEscaper = strings.NewReplacer(
	`\`, `\\`,
	`"`, `\"`,
	"\n", `\n`,
	"\r", `\n`,
)

func formatLabels(pairs ...string) string {
	// pairs are alternating label name, value.
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i+1 < len(pairs); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(pairs[i])
		b.WriteString(`="`)
		b.WriteString(labelEscaper.Replace(pairs[i+1]))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

// Render writes the Prometheus text exposition (version 0.0.4) of the
// registry to w. Series order is deterministic.
func (m *Metrics) Render(w io.Writer) error {
	_, err := io.WriteString(w, m.exposition())
	return err
}

// WritePrometheus is an alias for Render.
func (m *Metrics) WritePrometheus(w io.Writer) error { return m.Render(w) }

func (m *Metrics) exposition() string {
	var messages, files, ws int64
	var authSnap map[string]int64
	var httpSnap map[httpKey]int64
	var genericSnap map[string]int64
	var latCount, latSumNs int64
	var bucketCounts [len(latencyBuckets)]int64
	if m != nil {
		messages, files, ws = m.messages.Load(), m.files.Load(), m.ws.Load()
		latCount, latSumNs = m.latencyCount.Load(), m.latencySumNs.Load()
		for i := range m.latencyBuckets {
			bucketCounts[i] = m.latencyBuckets[i].Load()
		}
		m.mu.Lock()
		authSnap = make(map[string]int64, len(m.auth))
		for k, v := range m.auth {
			authSnap[k] = v
		}
		httpSnap = make(map[httpKey]int64, len(m.httpReq))
		for k, v := range m.httpReq {
			httpSnap[k] = v
		}
		genericSnap = make(map[string]int64, len(m.generic))
		for k, v := range m.generic {
			genericSnap[k] = v
		}
		m.mu.Unlock()
	}

	var b strings.Builder
	seen := make(map[string]bool)
	writeHead := func(name, help, typ string) {
		if seen[name] {
			return
		}
		seen[name] = true
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
	}

	writeHead("messages_total", "Total messages processed.", "counter")
	fmt.Fprintf(&b, "messages_total %d\n", messages)

	writeHead("files_total", "Total files processed.", "counter")
	fmt.Fprintf(&b, "files_total %d\n", files)

	writeHead("auth_total", "Total authentication attempts by result.", "counter")
	authKeys := make([]string, 0, len(authSnap))
	for k := range authSnap {
		authKeys = append(authKeys, k)
	}
	sort.Strings(authKeys)
	for _, k := range authKeys {
		fmt.Fprintf(&b, "auth_total%s %d\n", formatLabels("result", k), authSnap[k])
	}

	writeHead("ws_connections", "Currently open WebSocket connections.", "gauge")
	fmt.Fprintf(&b, "ws_connections %d\n", ws)

	writeHead("http_requests_total", "Total HTTP requests by method, path, and status.", "counter")
	httpKeys := make([]httpKey, 0, len(httpSnap))
	for k := range httpSnap {
		httpKeys = append(httpKeys, k)
	}
	sort.Slice(httpKeys, func(i, j int) bool {
		if httpKeys[i].method != httpKeys[j].method {
			return httpKeys[i].method < httpKeys[j].method
		}
		if httpKeys[i].path != httpKeys[j].path {
			return httpKeys[i].path < httpKeys[j].path
		}
		return httpKeys[i].status < httpKeys[j].status
	})
	for _, k := range httpKeys {
		fmt.Fprintf(&b, "http_requests_total%s %d\n",
			formatLabels("method", k.method, "path", k.path, "status", k.status), httpSnap[k])
	}

	writeHead("http_request_duration_seconds", "HTTP request latency in seconds.", "histogram")
	var cum int64
	for i, bound := range latencyBuckets {
		cum += bucketCounts[i]
		fmt.Fprintf(&b, "http_request_duration_seconds_bucket%s %d\n",
			formatLabels("le", strconv.FormatFloat(bound, 'g', -1, 64)), cum)
	}
	fmt.Fprintf(&b, "http_request_duration_seconds_bucket%s %d\n", formatLabels("le", "+Inf"), latCount)
	fmt.Fprintf(&b, "http_request_duration_seconds_sum %s\n",
		strconv.FormatFloat(float64(latSumNs)/float64(time.Second), 'g', -1, 64))
	fmt.Fprintf(&b, "http_request_duration_seconds_count %d\n", latCount)

	genericNames := make([]string, 0, len(genericSnap))
	for k := range genericSnap {
		genericNames = append(genericNames, k)
	}
	sort.Strings(genericNames)
	for _, name := range genericNames {
		writeHead(name, "Generic counter recorded via Inc/Add.", "counter")
		fmt.Fprintf(&b, "%s %d\n", name, genericSnap[name])
	}

	return b.String()
}

// Handler returns an http.Handler serving the Prometheus exposition at
// /metrics (any other path 404s; non-GET/HEAD methods 405). Mounting it at
// "/metrics" with a ServeMux or at "/" both work. A nil Metrics serves an
// all-zero exposition.
func (m *Metrics) Handler() http.Handler { return m }

// ServeHTTP implements http.Handler; see Handler.
func (m *Metrics) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil || r.URL.Path != "/metrics" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body := m.exposition()
	h := w.Header()
	h.Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = io.WriteString(w, body)
	}
}

// --- HTTP metrics middleware ---

// SimplifyPath reduces a raw URL path to a low-cardinality label value:
// numeric, UUID, and long-hex segments become "{id}". Query strings are
// stripped; "" and "/" map to "/".
func SimplifyPath(p string) string {
	p = normPath(p)
	if p == "/" {
		return "/"
	}
	parts := strings.Split(p, "/")
	out := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" {
			continue
		}
		if isIDSegment(seg) {
			seg = "{id}"
		}
		out = append(out, seg)
	}
	if len(out) == 0 {
		return "/"
	}
	return "/" + strings.Join(out, "/")
}

func isIDSegment(seg string) bool {
	if len(seg) >= 2 && seg[0] == '{' && seg[len(seg)-1] == '}' {
		return true
	}
	if isAllDigits(seg) {
		return true
	}
	if len(seg) == 36 && seg[8] == '-' && seg[13] == '-' && seg[18] == '-' && seg[23] == '-' && isHex(seg) {
		return true // UUID
	}
	if len(seg) >= 16 && isHexSegment(seg) {
		return true // long hex id
	}
	if len(seg) >= 32 {
		return true // long opaque token
	}
	return false
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '-' {
			continue
		}
		if ('0' > c || c > '9') && ('a' > c || c > 'f') && ('A' > c || c > 'F') {
			return false
		}
	}
	return len(s) > 0
}

func isHexSegment(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if ('0' > c || c > '9') && ('a' > c || c > 'f') && ('A' > c || c > 'F') {
			return false
		}
	}
	return len(s) > 0
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.wroteHeader {
		return
	}
	r.wroteHeader = true
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(p []byte) (int, error) {
	if !r.wroteHeader {
		r.WriteHeader(http.StatusOK)
	}
	return r.ResponseWriter.Write(p)
}

// Flush implements http.Flusher by delegation (streaming handlers).
func (r *statusRecorder) Flush() {
	if !r.wroteHeader {
		r.WriteHeader(http.StatusOK)
	}
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack implements http.Hijacker by delegation so WebSocket upgrades
// through Middleware keep working; a successful hijack records status 101.
func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := r.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("observability: underlying ResponseWriter does not support hijacking")
	}
	conn, rw, err := h.Hijack()
	if err == nil {
		r.wroteHeader = true
		r.status = http.StatusSwitchingProtocols
	}
	return conn, rw, err
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// Middleware returns a handler that records http_requests_total and
// http_request_duration_seconds for each request. The path label is the
// ServeMux route pattern when one is set (r.Pattern), otherwise
// SimplifyPath(r.URL.Path).
func (m *Metrics) Middleware(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		path := ""
		if r.Pattern != "" {
			// Patterns look like "GET example.com/items/{id}"; keep the path part.
			if i := strings.Index(r.Pattern, "/"); i >= 0 {
				path = r.Pattern[i:]
			} else {
				path = r.Pattern
			}
		} else if r.URL != nil {
			path = SimplifyPath(r.URL.Path)
		}
		m.ObserveHTTPRequest(r.Method, path, rec.status, time.Since(start))
	})
}

// MetricsMiddleware wraps next with m's metrics collection; equivalent to
// m.Middleware(next), provided for call-site readability.
func MetricsMiddleware(m *Metrics, next http.Handler) http.Handler {
	if m == nil {
		m = NewMetrics()
	}
	return m.Middleware(next)
}

// ---------------------------------------------------------------------------
// Health
// ---------------------------------------------------------------------------

// Health status values.
const (
	HealthOK       = "ok"
	HealthDegraded = "degraded"
)

// Version is reported in Health payloads (HealthHandler / NewHealth).
// Set it once at startup, before serving, e.g. observability.Version = "1.2.3".
var Version = "dev"

// processStart anchors UptimeSeconds to package init (monotonic clock).
var processStart = time.Now()

// Health is the JSON health payload.
type Health struct {
	Status        string `json:"status"`
	Version       string `json:"version"`
	UptimeSeconds int64  `json:"uptime_seconds"`
}

// Uptime returns time since package init.
func Uptime() time.Duration { return time.Since(processStart) }

// UptimeSeconds returns whole seconds since package init.
func UptimeSeconds() int64 { return int64(Uptime().Seconds()) }

// NewHealth builds an ok/degraded Health payload with the package Version
// and current uptime.
func NewHealth(status string) Health {
	return Health{Status: status, Version: Version, UptimeSeconds: UptimeSeconds()}
}

// HealthFor builds an "ok" Health for an explicit version and start time
// (e.g. a server-scoped start time rather than package init).
func HealthFor(version string, startedAt time.Time) Health {
	return Health{
		Status:        HealthOK,
		Version:       version,
		UptimeSeconds: int64(time.Since(startedAt).Seconds()),
	}
}

// OK reports whether the health status is "ok".
func (h Health) OK() bool { return h.Status == HealthOK }

// Pingable is anything that can ping its backing store with a context —
// *sql.DB satisfies it directly.
type Pingable interface {
	PingContext(ctx context.Context) error
}

// ErrNilStore is returned by CheckStoreE when pingable is nil.
var ErrNilStore = errors.New("observability: nil store")

func degradedHealth(err error) Health {
	_ = err // surfaced by CheckStoreE; CheckStore callers see only the status.
	return Health{Status: HealthDegraded, Version: Version, UptimeSeconds: UptimeSeconds()}
}

// CheckStore pings p with ctx and returns a Health payload: status "ok" on
// success, "degraded" on any failure (including a nil pingable). It never
// returns the underlying error; use CheckStoreE when you need it.
func CheckStore(ctx context.Context, pingable Pingable) Health {
	h, _ := CheckStoreE(ctx, pingable)
	return h
}

// CheckStoreE is CheckStore plus the ping error (nil on success).
func CheckStoreE(ctx context.Context, pingable Pingable) (Health, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if pingable == nil {
		return degradedHealth(ErrNilStore), ErrNilStore
	}
	if err := pingable.PingContext(ctx); err != nil {
		return degradedHealth(err), err
	}
	return NewHealth(HealthOK), nil
}

// HealthHandler serves Health JSON (200 when ok, 503 when degraded) using
// the package Version captured at call time.
func HealthHandler(pingable Pingable) http.Handler {
	return NewHealthHandler(Version, pingable)
}

// NewHealthHandler is HealthHandler with an explicit version string.
// The store is pinged with the request context on every scrape.
func NewHealthHandler(version string, pingable Pingable) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, err := CheckStoreE(r.Context(), pingable)
		h.Version = version
		code := http.StatusOK
		if err != nil || !h.OK() {
			code = http.StatusServiceUnavailable
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(code)
		_ = stdjson.NewEncoder(w).Encode(h)
	})
}

// ---------------------------------------------------------------------------
// Request ID middleware
// ---------------------------------------------------------------------------

// RequestIDHeader is the canonical request-ID header name.
const RequestIDHeader = "X-Request-Id"

type requestIDContextKey struct{}

var fallbackIDCounter atomic.Uint64

// NewRequestID returns a fresh 32-char lowercase hex ID from crypto/rand
// (16 bytes). If the system RNG fails it falls back to a nanotime+counter
// hex value rather than failing the request.
func NewRequestID() string {
	var b [16]byte
	if _, err := cryptorand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	n := fallbackIDCounter.Add(1)
	return fmt.Sprintf("%016x%016x", uint64(time.Now().UnixNano()), n)
}

func validRequestID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 33 || id[i] > 126 { // printable ASCII, no spaces/controls
			return false
		}
	}
	return true
}

// WithRequestID is middleware that ensures every request has an ID: a valid
// inbound X-Request-Id is reused, otherwise a fresh crypto/rand hex ID is
// generated. The ID is set on the response X-Request-Id header and stored
// in the request context (see RequestIDFrom).
func WithRequestID(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(RequestIDHeader)
		if !validRequestID(id) {
			id = NewRequestID()
		}
		w.Header().Set(RequestIDHeader, id)
		ctx := context.WithValue(r.Context(), requestIDContextKey{}, id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequestID is an alias for WithRequestID.
func RequestID(next http.Handler) http.Handler { return WithRequestID(next) }

// RequestIDFrom returns the request ID stored by WithRequestID, or "" when
// the context carries none (including a nil context).
func RequestIDFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if id, ok := ctx.Value(requestIDContextKey{}).(string); ok {
		return id
	}
	return ""
}

// RequestIDFromContext is an alias for RequestIDFrom.
func RequestIDFromContext(ctx context.Context) string { return RequestIDFrom(ctx) }

// ContextWithRequestID returns ctx carrying id (see RequestIDFrom), for
// code paths that mint IDs outside the middleware.
func ContextWithRequestID(ctx context.Context, id string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, requestIDContextKey{}, id)
}

// LoggerWithRequestID returns logger annotated with request_id from ctx, or
// logger unchanged when the context has no ID. A nil logger falls back to a
// JSON logger on os.Stderr.
func LoggerWithRequestID(ctx context.Context, logger *slog.Logger) *slog.Logger {
	if logger == nil {
		logger = NewLogger(os.Stderr, true)
	}
	if id := RequestIDFrom(ctx); id != "" {
		return logger.With("request_id", id)
	}
	return logger
}
