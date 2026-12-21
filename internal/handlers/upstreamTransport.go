package handlers

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// Separate reusable pools for distinct protocol policies. All are direct,
// bounded, and preserve the target URL's verified TLS identity.
func (r *Routy) getTransportForProtocol(protocol string) *http.Transport {
	r.transportOnce.Do(func() {
		r.transports = make(map[string]*http.Transport, 4)
		for _, mode := range []string{"auto", "http1", "h2", "h2c"} {
			r.transports[mode] = newUpstreamTransport(mode)
		}
	})
	if protocol == "" {
		protocol = "auto"
	}
	return r.transports[protocol]
}
func (r *Routy) getUpstreamTransport() *http.Transport { return r.getTransportForProtocol("auto") }
func (r *Routy) closeUpstreamTransports() {
	for _, tr := range r.transports {
		tr.CloseIdleConnections()
	}
}
func newUpstreamTransport(mode string) *http.Transport {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: time.Second,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   16,
	}
	protocols := new(http.Protocols)
	switch mode {
	case "auto":
		protocols.SetHTTP1(true)
		protocols.SetHTTP2(true)
	case "http1":
		protocols.SetHTTP1(true)
	case "h2":
		protocols.SetHTTP2(true)
		// Explicit h2 must not silently fall back to HTTP/1. Verify ALPN during
		// the TLS handshake before any application data can be written.
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		tr.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			if tr.TLSNextProto["h2"] == nil {
				return nil, fmt.Errorf("required HTTP/2 transport unavailable")
			}
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			if ip, err := netip.ParseAddr(host); err == nil {
				host = ip.WithZone("").String()
			}
			raw, err := tr.DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			cfg := tr.TLSClientConfig.Clone()
			cfg.ServerName = host
			cfg.NextProtos = []string{"h2"}
			conn := tls.Client(raw, cfg)
			handshake, cancel := context.WithTimeout(ctx, tr.TLSHandshakeTimeout)
			defer cancel()
			if err = conn.HandshakeContext(handshake); err != nil {
				_ = raw.Close()
				return nil, err
			}
			if conn.ConnectionState().NegotiatedProtocol != "h2" {
				_ = conn.Close()
				return nil, fmt.Errorf("upstream did not negotiate required HTTP/2")
			}
			return conn, nil
		}
	case "h2c":
		protocols.SetUnencryptedHTTP2(true)
		// The standard library installs both h2 handlers together before dialing.
		// If disabled (e.g. GODEBUG=http2client=0), never open a socket.
		tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			if tr.TLSNextProto["h2"] == nil {
				return nil, fmt.Errorf("required HTTP/2 transport unavailable")
			}
			return dialer.DialContext(ctx, network, address)
		}
	}
	tr.Protocols = protocols
	return tr
}
