package handlers

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/oorrwullie/routy/internal/identity"
	"github.com/oorrwullie/routy/internal/logging"
	"github.com/oorrwullie/routy/internal/models"
)

func TestClientIdentityHTTPAndWebSocket(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ROUTY_DATA_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, "denyList.json"), []byte(`["192.0.2.10","2001:db8::a","10.0.0.3"]`), 0600); err != nil {
		t.Fatal(err)
	}
	deny, err := models.GetDenyList()
	if err != nil {
		t.Fatal(err)
	}
	proxies, err := identity.ParseTrustedProxies([]string{"10.0.0.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	received := make(chan http.Header, 4)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- r.Header.Clone()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	path := models.Path{Location: "/", Target: upstream.URL}
	domain := models.Domain{Name: "example.test", Paths: []models.Path{path}}
	r := &Routy{denyList: deny, routes: &models.Routes{Domains: []models.Domain{domain}}, trustedProxies: proxies, accessLog: make(chan *http.Request, 4)}
	router := mux.NewRouter()
	r.handleHttp(router, domain, models.Subdomain{Name: domain.Name}, path)
	for _, tt := range []struct {
		name, peer, xff string
		status          int
		want            string
	}{
		{"direct blocked despite asserted address", "192.0.2.10:42", "198.51.100.1", 403, ""},
		{"mapped blocked", "[::ffff:192.0.2.10]:42", "198.51.100.1", 403, ""},
		{"ipv6 blocked", "[2001:0db8::a]:42", "198.51.100.1", 403, ""},
		{"trusted blocked suffix", "10.0.0.1:42", "198.51.100.1, 192.0.2.10, 10.0.0.2", 403, ""},
		{"denied trusted socket", "10.0.0.3:42", "198.51.100.1", 403, ""},
		{"bad trusted chain", "10.0.0.1:42", "", 400, ""},
		{"direct allowed despite forged blocked address", "192.0.2.11:42", "192.0.2.10", 204, "192.0.2.11"},
		{"trusted allowed", "10.0.0.1:42", "192.0.2.10, 198.51.100.2, 10.0.0.2", 204, "198.51.100.2"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			request := func() *http.Request {
				req := httptest.NewRequest("GET", "http://example.test/", nil)
				req.RemoteAddr = tt.peer
				req.Header.Set("X-Forwarded-For", tt.xff)
				req.Header.Set("X-Real-IP", "127.0.0.1")
				req.Header.Set("Forwarded", "for=127.0.0.1")
				req.Header.Set("X-Forwarded-Proto", "https")
				return req
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, request())
			if rec.Code != tt.status {
				t.Fatalf("HTTP status %d want %d", rec.Code, tt.status)
			}
			if tt.status != 204 {
				rec = httptest.NewRecorder()
				r.wsHandleFunc(path)(rec, request())
				if rec.Code != tt.status {
					t.Fatalf("WS status %d want %d", rec.Code, tt.status)
				}
				select {
				case <-received:
					t.Fatal("unexpected upstream request")
				default:
				}
				select {
				case <-r.accessLog:
					t.Fatal("unexpected allowed access entry")
				default:
				}
				return
			}
			hdr := <-received
			if hdr.Get("X-Forwarded-For") != tt.want || hdr.Get("X-Real-IP") != tt.want || hdr.Get("X-Forwarded-Proto") != "http" || hdr.Get("Forwarded") != "" {
				t.Fatalf("unexpected outbound identity: %v", hdr)
			}
			if got := logging.GetRequestRemoteAddress(<-r.accessLog); got != tt.want {
				t.Fatalf("log identity %q want %q", got, tt.want)
			}
		})
	}
}

func TestRawTLSDeniesSocketPeer(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ROUTY_DATA_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, "denyList.json"), []byte(`["127.0.0.1"]`), 0600); err != nil {
		t.Fatal(err)
	}
	deny, err := models.GetDenyList()
	if err != nil {
		t.Fatal(err)
	}
	in, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = upstream.Close() }()
	client, err := net.Dial("tcp", in.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	accepted, err := in.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = accepted.Close() }()
	r := &Routy{denyList: deny, EventLog: make(chan logging.EventLogMessage, 4)}
	done := make(chan struct{})
	go func() { r.proxyTLS(accepted, "example.test", upstream.Addr().String()); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("denied socket was not closed")
	}
	if err = client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err = client.Read(b[:]); err != io.EOF {
		t.Fatalf("expected closed socket, got %v", err)
	}
	if err = upstream.(*net.TCPListener).SetDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := upstream.Accept(); err == nil {
		_ = conn.Close()
		t.Fatal("denied peer reached upstream")
	}
}
