package handlers

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/oorrwullie/routy/internal/models"
)

func testProtocolTLS(t *testing.T, mode string, h2 bool) (int, string, int32) {
	t.Helper()
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); _, _ = w.Write([]byte(r.Proto)) }))
	server.EnableHTTP2 = h2
	server.StartTLS()
	defer server.Close()
	r, router := testTransportRouter(t, []models.Path{{Location: "/", Target: server.URL, UpstreamProtocol: mode}})
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	tr := r.getTransportForProtocol(mode)
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	tr.TLSClientConfig.RootCAs = roots
	rec := requestProxy(router, "/")
	return rec.Code, rec.Body.String(), requests.Load()
}
func TestExplicitUpstreamTLSProtocol(t *testing.T) {
	for _, tc := range []struct {
		mode   string
		h2     bool
		status int
		proto  string
		calls  int32
	}{
		{"http1", true, 200, "HTTP/1.1", 1},
		{"h2", true, 200, "HTTP/2.0", 1},
		{"h2", false, 502, "", 0},
	} {
		t.Run(tc.mode+tc.proto, func(t *testing.T) {
			status, body, calls := testProtocolTLS(t, tc.mode, tc.h2)
			if status != tc.status || calls != tc.calls || (tc.status == 200 && body != tc.proto) {
				t.Fatalf("status=%d proto=%q calls=%d", status, body, calls)
			}
		})
	}
}

func TestExplicitH2CAndAutoHTTP1(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(r.Proto)) }))
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	server.Config.Protocols = protocols
	server.Start()
	defer server.Close()
	_, router := testTransportRouter(t, []models.Path{{Location: "/h2c", Target: server.URL, UpstreamProtocol: "h2c"}, {Location: "/auto", Target: server.URL}})
	for _, tc := range []struct{ path, proto string }{{"/h2c", "HTTP/2.0"}, {"/auto", "HTTP/1.1"}} {
		rec := requestProxy(router, tc.path)
		if rec.Code != 200 || rec.Body.String() != tc.proto {
			t.Fatalf("%s status %d: %s", tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestStrictHTTP2DisabledFailsClosed(t *testing.T) {
	t.Setenv("GODEBUG", "http2client=0")
	for _, tc := range []struct{ mode, target string }{
		{"h2", "https://127.0.0.1:1"},
		{"h2c", "http://127.0.0.1:1"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			tr := newUpstreamTransport(tc.mode)
			defer tr.CloseIdleConnections()
			req := httptest.NewRequest("GET", tc.target, nil)
			_, err := tr.RoundTrip(req)
			if err == nil || !strings.Contains(err.Error(), "required HTTP/2 transport unavailable") {
				t.Fatalf("expected protocol availability error, got %v", err)
			}
		})
	}
}
