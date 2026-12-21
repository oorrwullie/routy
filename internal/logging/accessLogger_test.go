package logging

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/oorrwullie/routy/internal/identity"
)

func TestGetRequestRemoteAddress(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		remoteAddr string
		realIP     string
		forwarded  string
		want       string
	}{
		{
			name:       "remote addr used",
			remoteAddr: "192.168.1.10:1234",
			want:       "192.168.1.10",
		},
		{
			name:       "x-forwarded-for ignored",
			remoteAddr: "192.168.1.10:1234",
			forwarded:  "203.0.113.1, 198.51.100.2",
			want:       "192.168.1.10",
		},
		{
			name:       "x-real-ip ignored",
			remoteAddr: "192.168.1.10:1234",
			realIP:     "203.0.113.5",
			want:       "192.168.1.10",
		},
		{
			name:       "both untrusted headers ignored",
			remoteAddr: "192.168.1.10:1234",
			forwarded:  "203.0.113.9",
			realIP:     "203.0.113.5",
			want:       "192.168.1.10",
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := &http.Request{RemoteAddr: tt.remoteAddr, Header: http.Header{}}
			if tt.realIP != "" {
				req.Header.Set("X-Real-Ip", tt.realIP)
			}
			if tt.forwarded != "" {
				req.Header.Set("X-Forwarded-For", tt.forwarded)
			}

			if got := GetRequestRemoteAddress(req); got != tt.want {
				t.Fatalf("GetRequestRemoteAddress() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestIPAddrFromRemoteAddr(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		addr string
		want string
	}{
		{
			name: "with port",
			addr: "203.0.113.10:443",
			want: "203.0.113.10",
		},
		{
			name: "without port",
			addr: "203.0.113.10",
			want: "203.0.113.10",
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := ipAddrFromRemoteAddr(tt.addr); got != tt.want {
				t.Fatalf("ipAddrFromRemoteAddr(%q) = %q, want %q", tt.addr, got, tt.want)
			}
		})
	}
}

func TestAccessLogPreservesAdmittedIdentity(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ROUTY_DATA_DIR", dir)
	req := httptest.NewRequest("GET", "http://example.test/", nil)
	req.RemoteAddr = "10.0.0.1:443"
	req.Header.Set("X-Forwarded-For", "192.0.2.10")
	req.Header.Set("User-Agent", `browser", "IPAddress": "127.0.0.1`)
	proxies, err := identity.ParseTrustedProxies([]string{"10.0.0.1/32"})
	if err != nil {
		t.Fatal(err)
	}
	client, err := identity.Resolve(req, proxies)
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan *http.Request, 1)
	ch <- identity.WithClient(req, client)
	close(ch)
	if err := StartAccessLogger(ch); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "access.log"))
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]string
	if err = json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	if record["IPAddress"] != "192.0.2.10" || record["User-Agent"] != req.Header.Get("User-Agent") || strings.Count(string(data), `"IPAddress":`) != 1 {
		t.Fatalf("identity record corrupted: %s", data)
	}
}
