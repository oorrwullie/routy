// Package identity resolves client addresses at Routy's trust boundary.
package identity

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

type Client struct{ Peer, Address netip.Addr }
type contextKey struct{}

// ParseTrustedProxies accepts explicit CIDRs, never an implicit trusted network.
func ParseTrustedProxies(values []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		p, err := netip.ParsePrefix(value)
		if err != nil || p.Bits() == 0 || p.Addr().Is4In6() {
			return nil, fmt.Errorf("invalid trusted proxy CIDR %q (use nonzero native IPv4 or IPv6 CIDRs)", value)
		}
		prefixes = append(prefixes, p.Masked())
	}
	return prefixes, nil
}

// Peer parses a socket address and normalizes mapped IPv4 and IPv6 zones.
func Peer(remote string) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid socket peer")
	}
	return addr.WithZone("").Unmap(), nil
}

func trusted(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Resolve only accepts X-Forwarded-For from explicitly trusted socket peers.
// Each trusted ingress must append its authenticated immediate peer; walk the
// trusted suffix from right to left and stop at the first untrusted address.
func Resolve(r *http.Request, prefixes []netip.Prefix) (Client, error) {
	peer, err := Peer(r.RemoteAddr)
	if err != nil {
		return Client{}, err
	}
	c := Client{Peer: peer, Address: peer}
	if !trusted(peer, prefixes) {
		return c, nil
	}
	const maxHops = 64
	var hops []netip.Addr
	for _, field := range r.Header.Values("X-Forwarded-For") {
		for value := range strings.SplitSeq(field, ",") {
			if len(hops) >= maxHops {
				return Client{}, fmt.Errorf("too many forwarded hops")
			}
			addr, err := netip.ParseAddr(strings.TrimSpace(value))
			if err != nil || addr.Zone() != "" {
				return Client{}, fmt.Errorf("invalid forwarded address")
			}
			hops = append(hops, addr.Unmap())
		}
	}
	for i := len(hops) - 1; i >= 0; i-- {
		if !trusted(hops[i], prefixes) {
			c.Address = hops[i]
			return c, nil
		}
	}
	return Client{}, fmt.Errorf("trusted peer did not supply an untrusted client address")
}

func WithClient(r *http.Request, c Client) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), contextKey{}, c))
}
func FromRequest(r *http.Request) (Client, bool) {
	c, ok := r.Context().Value(contextKey{}).(Client)
	return c, ok
}

// SetForwarded rebuilds Routy-owned provenance from its admitted identity.
// Inbound scheme and host assertions are never trusted, even from trusted peers.
func SetForwarded(h http.Header, r *http.Request, c Client) {
	for key := range h {
		name := strings.ToLower(key)
		if strings.HasPrefix(name, "x-forwarded-") || name == "x-forwarded" || name == "forwarded" || name == "x-real-ip" ||
			name == "client-ip" || name == "x-client-ip" || name == "true-client-ip" || name == "cf-connecting-ip" ||
			name == "x-original-forwarded-for" || name == "client-cert" || name == "client-cert-chain" {
			delete(h, key)
		}
	}
	h.Set("X-Forwarded-For", c.Address.String())
	h.Set("X-Real-IP", c.Address.String())
	h.Set("X-Forwarded-Host", r.Host)
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	h.Set("X-Forwarded-Proto", scheme)
}
