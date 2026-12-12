package observability_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Bvesroy/ciphy/internal/observability"
)

// --- logger ---

func TestNewLoggerJSON(t *testing.T) {
	var buf strings.Builder
	log := observability.NewLogger(&buf, true)
	log.Info("hello", "k", "v")

	var rec map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &rec); err != nil {
		t.Fatalf("log line is not JSON: %v\n%s", err, buf.String())
	}
	if rec["service"] != "ciphy" {
		t.Errorf("service = %v, want ciphy", rec["service"])
	}
	if rec["msg"] != "hello" || rec["level"] != "INFO" || rec["k"] != "v" {
		t.Errorf("unexpected record: %v", rec)
	}
}

func TestNewLoggerText(t *testing.T) {
	var buf strings.Builder
	observability.NewLogger(&buf, false).Info("hello")
	out := buf.String()
	if !strings.Contains(out, "service=ciphy") || !strings.Contains(out, "msg=hello") {
		t.Errorf("text log missing attrs: %q", out)
	}
}

func TestNewLoggerNilWriter(t *testing.T) {
	if observability.NewLogger(nil, true) == nil {
		t.Fatal("NewLogger(nil, ...) returned nil")
	}
}

// --- metrics exposition ---

func scrape(t *testing.T, m *observability.Metrics) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, req)
	return rec
}

func TestMetricsExposition(t *testing.T) {
	m := observability.NewMetrics()
	m.IncMessage()
	m.IncMessage()
	m.AddMessage(1)
	m.IncFile()
	m.IncAuth("success")
	m.AddAuth("failure", 2)
	m.IncWSConnection()
	m.IncWSConnection()
	m.DecWSConnection()
	m.IncHTTPRequest(http.MethodGet, "/health", http.StatusOK)
	m.IncHTTPRequest(http.MethodGet, "/health", http.StatusOK)
	m.ObserveLatency(3 * time.Millisecond)
	m.ObserveLatency(600 * time.Millisecond)

	rec := scrape(t, m)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body:\n%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/plain") || !strings.Contains(ct, "version=0.0.4") {
		t.Errorf("Content-Type = %q", ct)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"# HELP messages_total",
		"# TYPE messages_total counter",
		"messages_total 3\n",
		"# TYPE files_total counter",
		"files_total 1\n",
		"# TYPE auth_total counter",
		`auth_total{result="success"} 1`,
		`auth_total{result="failure"} 2`,
		"# TYPE ws_connections gauge",
		"ws_connections 1\n",
		"# TYPE http_requests_total counter",
		`http_requests_total{method="GET",path="/health",status="200"} 2`,
		"# TYPE http_request_duration_seconds histogram",
		`http_request_duration_seconds_bucket{le="0.005"} 1`,
		`http_request_duration_seconds_bucket{le="0.5"} 1`,
		`http_request_duration_seconds_bucket{le="1"} 2`,
		`http_request_duration_seconds_bucket{le="+Inf"} 2`,
		"http_request_duration_seconds_sum 0.603",
		"http_request_duration_seconds_count 2",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("exposition missing %q\nbody:\n%s", want, body)
		}
	}
	if m.MessagesTotal() != 3 || m.FilesTotal() != 1 || m.WSConnections() != 1 ||
		m.AuthTotal("success") != 1 || m.HTTPRequestsTotal("GET", "/health", 200) != 2 {
		t.Errorf("getters disagree with exposition")
	}
}

func TestMetricsHandlerPathAndMethod(t *testing.T) {
	m := observability.NewMetrics()
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/other", http.StatusNotFound},
		{http.MethodPost, "/metrics", http.StatusMethodNotAllowed},
		{http.MethodHead, "/metrics", http.StatusOK},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		m.Handler().ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s %s: status = %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
		if tc.method == http.MethodHead && rec.Body.Len() != 0 {
			t.Errorf("HEAD /metrics wrote a body")
		}
	}
}

func TestMetricsGenericIncAdd(t *testing.T) {
	m := observability.NewMetrics()
	m.Inc("messages_total")
	m.Add("files_total", 3)
	m.Inc("custom_total")
	m.Add("custom_total", 4)
	m.Inc("auth_total") // labelled series: generic Inc must be a no-op
	body := scrape(t, m).Body.String()
	for _, want := range []string{
		"messages_total 1\n",
		"files_total 3\n",
		"# TYPE custom_total counter",
		"custom_total 5\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("exposition missing %q\nbody:\n%s", want, body)
		}
	}
	if strings.Count(body, "# TYPE auth_total") != 1 || strings.Contains(body, "\nauth_total ") || strings.Contains(body, "\nauth_total{") {
		t.Errorf("generic Inc polluted labelled auth_total:\n%s", body)
	}
}

func TestMetricsLabelEscaping(t *testing.T) {
	m := observability.NewMetrics()
	m.IncAuth(`a"b\c`)
	body := scrape(t, m).Body.String()
	if !strings.Contains(body, `auth_total{result="a\"b\\c"} 1`) {
		t.Errorf("label value not escaped:\n%s", body)
	}
}

func TestMetricsWSGaugeClampsAtZero(t *testing.T) {
	m := observability.NewMetrics()
	m.DecWSConnection()
	m.AddWSConnections(-5)
	if got := m.WSConnections(); got != 0 {
		t.Errorf("ws gauge = %d, want 0 (clamped)", got)
	}
	m.SetWSConnections(7)
	if got := scrape(t, m).Body.String(); !strings.Contains(got, "ws_connections 7\n") {
		t.Errorf("gauge not rendered: %s", got)
	}
}

func TestMetricsZeroValueAndNil(t *testing.T) {
	var zm observability.Metrics
	zm.IncMessage()
	if !strings.Contains(scrape(t, &zm).Body.String(), "messages_total 1\n") {
		t.Error("zero-value Metrics not usable")
	}
	var nilm *observability.Metrics
	nilm.IncMessage() // must not panic
	nilm.ObserveLatency(time.Second)
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	nilm.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "messages_total 0\n") {
		t.Errorf("nil Metrics handler: code=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestMetricsConcurrent(t *testing.T) {
	m := observability.NewMetrics()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				m.IncMessage()
				m.IncAuth("success")
			}
		}()
	}
	wg.Wait()
	if m.MessagesTotal() != 800 || m.AuthTotal("success") != 800 {
		t.Errorf("concurrent counts = %d/%d, want 800/800", m.MessagesTotal(), m.AuthTotal("success"))
	}
}

func TestSimplifyPath(t *testing.T) {
	for in, want := range map[string]string{
		"":              "/",
		"/":             "/",
		"/health":       "/health",
		"/api/users/42": "/api/users/{id}",
		"/api/conversations/550e8400-e29b-41d4-a716-446655440000": "/api/conversations/{id}",
		"/files/deadbeefcafebabe1234":                             "/files/{id}",
		"/a/b?x=1&y=2":                                            "/a/b",
		"/items/{id}":                                             "/items/{id}",
	} {
		if got := observability.SimplifyPath(in); got != want {
			t.Errorf("SimplifyPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMetricsMiddleware(t *testing.T) {
	m := observability.NewMetrics()
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
	})
	h := m.Middleware(next)
	req := httptest.NewRequest(http.MethodPost, "/api/things/99", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201", rec.Code)
	}
	body := scrape(t, m).Body.String()
	want := `http_requests_total{method="POST",path="/api/things/{id}",status="201"} 1`
	if !strings.Contains(body, want) {
		t.Errorf("middleware did not record %q\nbody:\n%s", want, body)
	}
	if !strings.Contains(body, "http_request_duration_seconds_count 1") {
		t.Errorf("middleware did not observe latency:\n%s", body)
	}
}

// --- health ---

type fakePing struct{ err error }

func (f fakePing) PingContext(context.Context) error { return f.err }

func TestCheckStore(t *testing.T) {
	ok := observability.CheckStore(context.Background(), fakePing{})
	if ok.Status != observability.HealthOK || !ok.OK() || ok.UptimeSeconds < 0 {
		t.Errorf("healthy store: %+v", ok)
	}
	boom := errors.New("boom")
	h, err := observability.CheckStoreE(context.Background(), fakePing{err: boom})
	if h.Status != observability.HealthDegraded || !errors.Is(err, boom) {
		t.Errorf("failing store: h=%+v err=%v", h, err)
	}
	if got := observability.CheckStore(context.Background(), nil); got.Status != observability.HealthDegraded {
		t.Errorf("nil store: %+v, want degraded", got)
	}
	if _, err := observability.CheckStoreE(context.Background(), nil); !errors.Is(err, observability.ErrNilStore) {
		t.Errorf("nil store err = %v, want ErrNilStore", err)
	}
	if hf := observability.HealthFor("9.9.9", time.Now().Add(-2*time.Second)); hf.Version != "9.9.9" || hf.UptimeSeconds < 2 {
		t.Errorf("HealthFor: %+v", hf)
	}
}

func TestHealthHandler(t *testing.T) {
	for _, tc := range []struct {
		name string
		ping observability.Pingable
		code int
		want string
	}{
		{"ok", fakePing{}, http.StatusOK, `"status":"ok"`},
		{"down", fakePing{err: errors.New("x")}, http.StatusServiceUnavailable, `"status":"degraded"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := observability.NewHealthHandler("1.2.3", tc.ping)
			req := httptest.NewRequest(http.MethodGet, "/health", nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.code {
				t.Errorf("code = %d, want %d", rec.Code, tc.code)
			}
			var payload observability.Health
			if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
				t.Fatalf("bad JSON health: %v (%s)", err, rec.Body.String())
			}
			if payload.Version != "1.2.3" || !strings.Contains(rec.Body.String(), tc.want) {
				t.Errorf("payload = %+v raw=%s", payload, rec.Body.String())
			}
		})
	}
}

// --- request ID middleware ---

var hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)

func TestWithRequestIDGenerates(t *testing.T) {
	var seen string
	next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = observability.RequestIDFrom(r.Context())
	})
	h := observability.WithRequestID(next)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !hex32.MatchString(seen) {
		t.Errorf("context ID %q is not 32-char hex", seen)
	}
	if hdr := rec.Header().Get(observability.RequestIDHeader); hdr != seen {
		t.Errorf("response header %q != context ID %q", hdr, seen)
	}
	firstID := seen

	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Header().Get(observability.RequestIDHeader) == firstID {
		t.Error("two generated IDs collided")
	}
}

func TestWithRequestIDPreservesInboundAndRejectsBad(t *testing.T) {
	next := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {})
	h := observability.WithRequestID(next)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set(observability.RequestIDHeader, "abc-123")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get(observability.RequestIDHeader); got != "abc-123" {
		t.Errorf("valid inbound ID not preserved: %q", got)
	}

	for _, bad := range []string{"has space", strings.Repeat("x", 200)} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set(observability.RequestIDHeader, bad)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get(observability.RequestIDHeader); got == bad || !hex32.MatchString(got) {
			t.Errorf("bad inbound ID %q not replaced, got %q", bad, got)
		}
	}
}

func TestRequestIDFromMissing(t *testing.T) {
	if observability.RequestIDFrom(context.Background()) != "" {
		t.Error("empty context should yield empty ID")
	}
	ctx := observability.ContextWithRequestID(context.Background(), "xyz")
	if observability.RequestIDFrom(ctx) != "xyz" {
		t.Error("ContextWithRequestID round-trip failed")
	}
	if id := observability.NewRequestID(); !hex32.MatchString(id) || id == observability.NewRequestID() {
		t.Errorf("NewRequestID produced bad/duplicate ID %q", id)
	}
}
