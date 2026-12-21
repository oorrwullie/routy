package handlers

import (
	"github.com/gorilla/mux"
	"github.com/oorrwullie/routy/internal/logging"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/oorrwullie/routy/internal/models"
)

func TestCorsAllowedOrigin(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		origin       string
		allowOrigins []string
		allowCreds   bool
		wantOrigin   string
		wantVary     bool
	}{
		{
			name:         "no origin",
			origin:       "",
			allowOrigins: []string{"*"},
			wantOrigin:   "",
			wantVary:     false,
		},
		{
			name:         "no allow list",
			origin:       "https://a.example",
			allowOrigins: nil,
			wantOrigin:   "",
			wantVary:     false,
		},
		{
			name:         "wildcard without credentials",
			origin:       "https://a.example",
			allowOrigins: []string{"*"},
			wantOrigin:   "*",
			wantVary:     false,
		},
		{
			name:         "wildcard with credentials",
			origin:       "https://a.example",
			allowOrigins: []string{"*"},
			allowCreds:   true,
			wantOrigin:   "",
			wantVary:     false,
		},
		{
			name:         "explicit match",
			origin:       "https://a.example",
			allowOrigins: []string{"https://a.example"},
			wantOrigin:   "https://a.example",
			wantVary:     true,
		},
		{
			name:         "no match",
			origin:       "https://a.example",
			allowOrigins: []string{"https://b.example"},
			wantOrigin:   "",
			wantVary:     false,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			gotOrigin, gotVary := corsAllowedOrigin(tt.origin, tt.allowOrigins, tt.allowCreds)
			if gotOrigin != tt.wantOrigin {
				t.Fatalf("origin mismatch: got %q want %q", gotOrigin, tt.wantOrigin)
			}
			if gotVary != tt.wantVary {
				t.Fatalf("vary mismatch: got %v want %v", gotVary, tt.wantVary)
			}
		})
	}
}

func TestApplyCORSHeaders(t *testing.T) {
	t.Parallel()

	cfg := &models.CORSConfig{
		AllowOrigins:     []string{"https://twh.org.ph"},
		AllowMethods:     []string{"GET", "POST", "OPTIONS"},
		AllowHeaders:     []string{"Content-Type", "Authorization"},
		ExposeHeaders:    []string{"X-Request-Id"},
		AllowCredentials: true,
		MaxAge:           600,
	}

	req := httptest.NewRequest(http.MethodGet, "https://twh-example.pyrous.net/", nil)
	req.Header.Set("Origin", "https://twh.org.ph")
	rec := httptest.NewRecorder()

	applyCORSHeaders(rec, req, cfg)

	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://twh.org.ph" {
		t.Fatalf("allow-origin header mismatch: got %q", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Fatalf("allow-credentials header mismatch: got %q", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Methods"); got != "GET, POST, OPTIONS" {
		t.Fatalf("allow-methods header mismatch: got %q", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Headers"); got != "Content-Type, Authorization" {
		t.Fatalf("allow-headers header mismatch: got %q", got)
	}
	if got := rec.Header().Get("Access-Control-Expose-Headers"); got != "X-Request-Id" {
		t.Fatalf("expose-headers header mismatch: got %q", got)
	}
	if got := rec.Header().Get("Access-Control-Max-Age"); got != "600" {
		t.Fatalf("max-age header mismatch: got %q", got)
	}
	if got := rec.Header().Get("Vary"); got != "Origin" {
		t.Fatalf("vary header mismatch: got %q", got)
	}
}

func TestConfiguredCORSPolicyOwnsResponse(t *testing.T) {
	var calls atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Access-Control-Expose-Headers", "Backend-Secret")
		w.Header().Add("Vary", "Accept-Encoding")
		w.WriteHeader(http.StatusAccepted)
	}))
	defer backend.Close()
	cfg := &models.CORSConfig{AllowOrigins: []string{"https://allowed.example"}, AllowCredentials: true, AllowMethods: []string{"GET", "POST"}, AllowHeaders: []string{"Content-Type", "Authorization"}}
	domain := models.Domain{Name: "example.test", Subdomains: []models.Subdomain{{Name: "api", CORS: cfg, Paths: []models.Path{{Location: "/", Target: backend.URL}}}}}
	r := &Routy{routes: &models.Routes{Domains: []models.Domain{domain}}, denyList: &models.DenyList{}, accessLog: make(chan logging.AccessLogEntry, 20), eventLog: make(chan logging.EventLogMessage, 20)}
	router := mux.NewRouter()
	r.registerHTTPRoutes(router)
	for _, tc := range []struct {
		name, method, origin, requested, headers string
		status                                   int
		forwarded, allowed                       bool
	}{
		{"allowed actual", "GET", "https://allowed.example", "", "", 202, true, true},
		{"denied actual", "GET", "https://denied.example", "", "", 202, true, false},
		{"no origin", "GET", "", "", "", 202, true, false},
		{"ordinary OPTIONS", "OPTIONS", "", "", "", 202, true, false},
		{"allowed preflight", "OPTIONS", "https://allowed.example", "POST", "content-type, AUTHORIZATION", 204, false, true},
		{"denied origin", "OPTIONS", "https://denied.example", "POST", "Content-Type", 403, false, false},
		{"denied method", "OPTIONS", "https://allowed.example", "DELETE", "Content-Type", 403, false, false},
		{"denied header", "OPTIONS", "https://allowed.example", "POST", "X-Other", 403, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := calls.Load()
			req := httptest.NewRequest(tc.method, "http://api.example.test/", nil)
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.requested != "" {
				req.Header.Set("Access-Control-Request-Method", tc.requested)
			}
			if tc.headers != "" {
				req.Header.Set("Access-Control-Request-Headers", tc.headers)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status=%d want %d", rec.Code, tc.status)
			}
			if (calls.Load() > before) != tc.forwarded {
				t.Fatal("unexpected forwarding")
			}
			origins := rec.Header().Values("Access-Control-Allow-Origin")
			if tc.allowed {
				if len(origins) != 1 || origins[0] != tc.origin || rec.Header().Get("Access-Control-Allow-Credentials") != "true" {
					t.Fatalf("unexpected allow policy: %v", rec.Header())
				}
			} else if len(origins) != 0 || rec.Header().Get("Access-Control-Allow-Credentials") != "" {
				t.Fatalf("unexpected CORS permission: %v", rec.Header())
			}
			if rec.Header().Get("Access-Control-Expose-Headers") != "" {
				t.Fatal("upstream CORS leaked")
			}
			vary := strings.Join(rec.Header().Values("Vary"), ",")
			if !strings.Contains(vary, "Origin") || tc.forwarded && !strings.Contains(vary, "Accept-Encoding") {
				t.Fatalf("incorrect vary: %s", vary)
			}
		})
	}
}

func TestCORSRejectsAmbiguousOriginAndInvalidPolicy(t *testing.T) {
	req := httptest.NewRequest(http.MethodOptions, "http://example.test/", nil)
	req.Header.Add("Origin", "https://allowed.example")
	req.Header.Add("Origin", "https://other.example")
	req.Header.Set("Access-Control-Request-Method", "GET")
	cfg := &models.CORSConfig{AllowOrigins: []string{"https://allowed.example"}, AllowMethods: []string{"GET"}, AllowCredentials: true}
	if allowPreflight(req, cfg) {
		t.Fatal("ambiguous origin admitted")
	}
	rec := httptest.NewRecorder()
	applyCORSHeaders(rec, req, cfg)
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("ambiguous origin allowed")
	}
	req.Header.Set("Origin", "https://allowed.example")
	cfg.AllowOrigins = append(cfg.AllowOrigins, "*")
	if allowPreflight(req, cfg) {
		t.Fatal("invalid wildcard policy admitted")
	}
}

func TestCORSInformationalAndTrailers(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Link", "</style.css>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Set("Trailer", "Access-Control-Allow-Credentials, X-Result")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("X-Result", "complete")
	}))
	defer backend.Close()
	cfg := &models.CORSConfig{AllowOrigins: []string{"https://allowed.example"}, AllowCredentials: true}
	domain := models.Domain{Name: "example.test", Subdomains: []models.Subdomain{{Name: "api", CORS: cfg, Paths: []models.Path{{Location: "/", Target: backend.URL}}}}}
	r := &Routy{routes: &models.Routes{Domains: []models.Domain{domain}}, denyList: &models.DenyList{}, accessLog: make(chan logging.AccessLogEntry, 2), eventLog: make(chan logging.EventLogMessage, 2)}
	router := mux.NewRouter()
	r.registerHTTPRoutes(router)
	server := httptest.NewServer(router)
	defer server.Close()
	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "api.example.test"
	req.Header.Set("Origin", "https://allowed.example")
	sawEarly := false
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
		if code == 103 {
			sawEarly = true
			if h.Get("Access-Control-Allow-Origin") != "" || h.Get("Link") == "" {
				t.Errorf("incorrect early hints: %v", h)
			}
		}
		return nil
	}}))
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !sawEarly || string(body) != "ok" || resp.Header.Get("Access-Control-Allow-Origin") != "https://allowed.example" || resp.Header.Get("Vary") != "Origin" {
		t.Fatalf("incorrect final response: early=%t body=%q header=%v", sawEarly, body, resp.Header)
	}
	if resp.Trailer.Get("Access-Control-Allow-Credentials") != "" || resp.Trailer.Get("X-Result") != "complete" {
		t.Fatalf("incorrect trailers: %v", resp.Trailer)
	}
}

func TestWildcardRejectsMalformedOriginAndTokens(t *testing.T) {
	req := httptest.NewRequest(http.MethodOptions, "http://example.test/", nil)
	cfg := &models.CORSConfig{AllowOrigins: []string{"*"}, AllowMethods: []string{"*"}, AllowHeaders: []string{"*"}}
	req.Header.Set("Access-Control-Request-Method", "GET")
	req.Header.Set("Origin", "https://one.example, https://two.example")
	if allowPreflight(req, cfg) {
		t.Fatal("coalesced origins accepted")
	}
	req.Header.Set("Origin", "https://one.example")
	req.Header.Set("Access-Control-Request-Method", "GET POST")
	if allowPreflight(req, cfg) {
		t.Fatal("malformed method accepted")
	}
	req.Header.Set("Access-Control-Request-Method", "GET")
	req.Header.Set("Access-Control-Request-Headers", "X Test")
	if allowPreflight(req, cfg) {
		t.Fatal("malformed header accepted")
	}
}
