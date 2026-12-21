package handlers

import (
	"net"
	"net/http"
	"time"
)

// One direct, reusable transport. The target URL determines dial authority,
// default port and verified TLS identity; the public HTTP Host stays separate.
// No implicit environment proxy is used for configured internal backends.
func (r *Routy) getUpstreamTransport() *http.Transport {
	r.transportOnce.Do(func() {
		dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		r.transport = &http.Transport{
			DialContext:           dialer.DialContext,
			ForceAttemptHTTP2:     true,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			IdleConnTimeout:       90 * time.Second,
			ExpectContinueTimeout: time.Second,
			MaxIdleConns:          100,
			MaxIdleConnsPerHost:   16,
		}
	})
	return r.transport
}
