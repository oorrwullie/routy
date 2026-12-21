package handlers

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/oorrwullie/routy/internal/logging"
	"github.com/oorrwullie/routy/internal/models"
)

func testTransportRouter(t *testing.T, paths []models.Path) (*Routy, *mux.Router) {
	t.Helper()
	d := models.Domain{Name: "public.example", Paths: paths}
	r := &Routy{routes: &models.Routes{Domains: []models.Domain{d}}, denyList: &models.DenyList{}, accessLog: make(chan *http.Request, 100), EventLog: make(chan logging.EventLogMessage, 20)}
	router := mux.NewRouter()
	r.registerHTTPRoutes(router)
	t.Cleanup(r.getUpstreamTransport().CloseIdleConnections)
	return r, router
}
func requestProxy(router http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest("GET", "http://public.example"+path, nil))
	return rec
}

func TestPerRouteBackendAndSharedPool(t *testing.T) {
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "first %s %s", r.Host, r.URL.RequestURI())
	}))
	defer first.Close()
	var connections atomic.Int32
	second := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "second %s %s", r.Host, r.URL.RequestURI())
	}))
	second.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			connections.Add(1)
		}
	}
	second.Start()
	defer second.Close()
	r, router := testTransportRouter(t, []models.Path{{Location: "/a", Target: first.URL + "/base?fixed=1"}, {Location: "/b", Target: second.URL}, {Location: "/c", Target: second.URL}})
	for _, tc := range []struct{ path, want string }{
		{"/a?query=2", "first public.example /base/a?fixed=1&query=2"},
		{"/b", "second public.example /b"},
		{"/c", "second public.example /c"},
		{"/b", "second public.example /b"},
	} {
		rec := requestProxy(router, tc.path)
		if rec.Code != 200 || rec.Body.String() != tc.want {
			t.Fatalf("%s: status %d body %q", tc.path, rec.Code, rec.Body.String())
		}
	}
	if connections.Load() != 1 {
		t.Fatalf("shared backend pool opened %d sockets", connections.Load())
	}
	if r.getUpstreamTransport() != r.getUpstreamTransport() {
		t.Fatal("transport not reused")
	}
}

func TestUpstreamDefaultPort(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(r.Host)) }))
	defer backend.Close()
	r, router := testTransportRouter(t, []models.Path{{Location: "/", Target: "http://backend.example"}})
	tr := r.getUpstreamTransport()
	original := tr.DialContext
	var addr string
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		addr = address
		return original(ctx, network, backend.Listener.Addr().String())
	}
	if rec := requestProxy(router, "/"); rec.Code != 200 || rec.Body.String() != "public.example" {
		t.Fatalf("default port failed: %d %s", rec.Code, rec.Body.String())
	}
	if addr != "backend.example:80" {
		t.Fatalf("wrong dial authority: %s", addr)
	}
}
func TestVerifiedUpstreamTLSIdentityAndHTTP2(t *testing.T) {
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "%s %s %s", r.Host, r.TLS.ServerName, r.Proto)
	}))
	backend.EnableHTTP2 = true
	backend.StartTLS()
	defer backend.Close()
	roots := x509.NewCertPool()
	roots.AddCert(backend.Certificate())
	// Use a DNS name from the real httptest certificate and dial only the fixture.
	name := backend.Certificate().DNSNames[0]
	if strings.Contains(name, "*") {
		t.Fatal("fixture DNS name must be concrete")
	}
	u, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	r, router := testTransportRouter(t, []models.Path{{Location: "/ok", Target: "https://" + net.JoinHostPort(name, u.Port())}, {Location: "/bad", Target: "https://" + net.JoinHostPort("wrong.invalid", u.Port())}})
	tr := r.getUpstreamTransport()
	tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	original := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return original(ctx, network, backend.Listener.Addr().String())
	}
	rec := requestProxy(router, "/ok")
	if rec.Code != 200 || rec.Body.String() != "public.example "+name+" HTTP/2.0" {
		t.Fatalf("TLS identity or HTTP2 failure: %d %s", rec.Code, rec.Body.String())
	}
	if rec = requestProxy(router, "/bad"); rec.Code != http.StatusBadGateway {
		t.Fatalf("wrong TLS identity accepted: %d", rec.Code)
	}
}

func TestProxiedRequestCancellation(t *testing.T) {
	entered := make(chan struct{})
	cancelled := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-r.Context().Done()
		close(cancelled)
	}))
	defer backend.Close()
	_, router := testTransportRouter(t, []models.Path{{Location: "/", Target: backend.URL}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := httptest.NewRequest("GET", "http://public.example/", nil).WithContext(ctx)
	done := make(chan struct{})
	go func() { router.ServeHTTP(httptest.NewRecorder(), req); close(done) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("backend never entered")
	}
	cancel()
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("backend context not canceled")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("proxy did not return after cancellation")
	}
}
