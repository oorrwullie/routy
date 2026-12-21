package identity

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestResolve(t *testing.T) {
	proxies, err := ParseTrustedProxies([]string{"10.0.0.0/24", "2001:db8:1::/64"})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, peer string
		xff        []string
		want       string
		fail       bool
	}{
		{"direct", "192.0.2.10:1234", []string{"198.51.100.1"}, "192.0.2.10", false},
		{"mapped direct", "[::ffff:192.0.2.10]:1234", nil, "192.0.2.10", false},
		{"ipv6 direct", "[2001:db8::1]:443", nil, "2001:db8::1", false},
		{"trusted suffix", "10.0.0.1:443", []string{"192.0.2.5, 198.51.100.9", "10.0.0.2"}, "198.51.100.9", false},
		{"mixed suffix", "[2001:db8:1::1]:443", []string{"[bad]"}, "", true},
		{"mapped proxy", "[::ffff:10.0.0.1]:443", []string{"::ffff:192.0.2.5"}, "192.0.2.5", false},
		{"trusted no chain", "10.0.0.1:443", nil, "", true},
		{"trusted only", "10.0.0.1:443", []string{"10.0.0.2"}, "", true},
		{"trusted malformed", "10.0.0.1:443", []string{"192.0.2.5, "}, "", true},
		{"trusted scoped", "10.0.0.1:443", []string{"fe80::1%eth0"}, "", true},
		{"invalid peer", "not-an-ip", nil, "", true},
		{"long chain", "10.0.0.1:443", []string{strings.Repeat("10.0.0.2,", 64) + "192.0.2.5"}, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "http://example.test/", nil)
			req.RemoteAddr = tt.peer
			req.Header.Set("X-Real-IP", "203.0.113.8")
			for _, line := range tt.xff {
				req.Header.Add("X-Forwarded-For", line)
			}
			c, err := Resolve(req, proxies)
			if tt.fail {
				if err == nil {
					t.Fatal("expected rejection")
				}
				return
			}
			if err != nil || c.Address.String() != tt.want {
				t.Fatalf("got %v, %v; want %v", c.Address, err, tt.want)
			}
		})
	}
}
func TestParseTrustedProxies(t *testing.T) {
	for _, v := range []string{"0.0.0.0/0", "::/0", "not-ip", "10.0.0.1", "::ffff:10.0.0.1/128"} {
		if _, err := ParseTrustedProxies([]string{v}); err == nil {
			t.Fatalf("accepted %q", v)
		}
	}
}
func TestSetForwarded(t *testing.T) {
	req := httptest.NewRequest("GET", "https://example.test/", nil)
	req.RemoteAddr = "192.0.2.5:443"
	req.TLS = &tls.ConnectionState{}
	hdr := http.Header{"Forwarded": {"for=127.0.0.1"}, "X-Forwarded-For": {"127.0.0.1"}, "x-forwarded-other": {"evil"}, "X-Real-Ip": {"127.0.0.1"}, "X-Forwarded-Host": {"evil.test"}, "X-Forwarded-Proto": {"http"}, "Client-Cert": {"forged"}, "Authorization": {"Bearer test"}}
	c, err := Resolve(req, nil)
	if err != nil {
		t.Fatal(err)
	}
	SetForwarded(hdr, req, c)
	if hdr.Get("X-Forwarded-For") != "192.0.2.5" || hdr.Get("X-Real-IP") != "192.0.2.5" || hdr.Get("X-Forwarded-Host") != "example.test" || hdr.Get("X-Forwarded-Proto") != "https" {
		t.Fatalf("incorrect rebuilt headers: %v", hdr)
	}
	if hdr.Get("Forwarded") != "" || hdr.Get("Client-Cert") != "" || hdr.Get("Authorization") != "Bearer test" {
		t.Fatalf("incorrect sanitized headers: %v", hdr)
	}
	// Check even noncanonical map keys without using a header accessor.
	for name := range hdr {
		if strings.EqualFold(name, "X-Forwarded-Other") {
			t.Fatalf("unexpected forwarded header: %q", name)
		}
	}
}
