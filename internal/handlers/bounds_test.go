package handlers

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/oorrwullie/routy/internal/models"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func TestBoundedHTTPServer(t *testing.T) {
	srv := boundedHTTPServer("", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	if srv.ReadHeaderTimeout <= 0 || srv.IdleTimeout <= 0 || srv.ReadTimeout != 0 || srv.WriteTimeout != 0 {
		t.Fatal("incorrect stream-safe defaults")
	}
	srv.ReadHeaderTimeout = 50 * time.Millisecond
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	go func() { _ = srv.Serve(l) }()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err = c.Write([]byte("GET / HTTP/1.1\r\nHost:")); err != nil {
		t.Fatal(err)
	}
	if err = c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadAll(c)
	if err != nil {
		t.Fatalf("incomplete headers not closed: %v", err)
	}
	resp, err := http.Get("http://" + l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		t.Fatalf("healthy request: %d", resp.StatusCode)
	}
}

func TestUpstreamBounds(t *testing.T) {
	r := &Routy{routes: &models.Routes{}}
	tr := r.getUpstreamTransport()
	defer tr.CloseIdleConnections()
	if tr.TLSHandshakeTimeout <= 0 || tr.ResponseHeaderTimeout <= 0 || tr.IdleConnTimeout <= 0 || tr.MaxIdleConns <= 0 {
		t.Fatal("unbounded transport")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := tr.DialContext(ctx, "tcp", "127.0.0.1:1")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("dial ignored cancellation: %v", err)
	}
	tr.ResponseHeaderTimeout = 50 * time.Millisecond
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { <-req.Context().Done() }))
	defer backend.Close()
	client := &http.Client{Transport: tr, Timeout: time.Second}
	resp, err := client.Get(backend.URL)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("stalled headers succeeded")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("expected header timeout: %v", err)
	}
}

func TestTLSRelayIdleAndOneWayActivity(t *testing.T) {
	a, client := net.Pipe()
	b, backend := net.Pipe()
	defer func() { _ = client.Close(); _ = backend.Close() }()
	done := make(chan struct{})
	go func() { relayTLS(a, b, 200*time.Millisecond, time.Second); close(done) }()
	if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := backend.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		written := make(chan error, 1)
		go func() { _, err := client.Write([]byte("x")); written <- err }()
		var p [1]byte
		if _, err := io.ReadFull(backend, p[:]); err != nil || p[0] != 'x' {
			t.Fatalf("active relay stopped: %q %v", p, err)
		}
		if err := <-written; err != nil {
			t.Fatal(err)
		}
		time.Sleep(60 * time.Millisecond)
	}
	select {
	case <-done:
		t.Fatal("one-way activity did not extend session")
	case <-time.After(30 * time.Millisecond):
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("idle relay not closed")
	}
}

func TestTLSRelayStalledWriter(t *testing.T) {
	a, client := net.Pipe()
	b, backend := net.Pipe()
	defer func() { _ = client.Close(); _ = backend.Close() }()
	done := make(chan struct{})
	go func() { relayTLS(a, b, time.Second, 50*time.Millisecond); close(done) }()
	if err := client.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("stalled write left relay running")
	}
}

func TestTLSSessionLimitAndRecovery(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	defer func() { _ = upstream.Close() }()
	h := newTLSAdmissionListener(raw, &Routy{denyList: &models.DenyList{}}, map[string]string{"test.example": upstream.Addr().String()}, 4, time.Second)
	h.sessions = make(chan struct{}, 1)
	defer func() { _ = h.Close() }()
	go func() {
		c, err := h.Accept()
		if err == nil {
			_ = c.Close()
		}
	}()
	hello, err := tlsClientHelloBytes("test.example")
	if err != nil {
		t.Fatal(err)
	}
	connect := func() net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		if err = c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err = c.Write(hello); err != nil {
			t.Fatal(err)
		}
		return c
	}
	accept := func() net.Conn {
		t.Helper()
		if err := upstream.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		c, err := upstream.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	first := connect()
	firstBackend := accept()
	second := connect()
	var buf [1]byte
	if _, err := second.Read(buf[:]); err == nil {
		t.Fatal("excess session admitted")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("excess session not promptly rejected")
	}
	_ = first.Close()
	_ = firstBackend.Close()
	until := time.Now().Add(time.Second)
	for len(h.sessions) != 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if len(h.sessions) != 0 {
		t.Fatal("session slot leaked")
	}
	third := connect()
	thirdBackend := accept()
	_ = third.Close()
	_ = thirdBackend.Close()
}

func TestHTTP2StalledFrameClosesActiveConnection(t *testing.T) {
	entered := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-r.Context().Done()
	}))
	srv.Config = boundedHTTPServer("", srv.Config.Handler)
	srv.Config.HTTP2.SendPingTimeout = 50 * time.Millisecond
	srv.Config.HTTP2.PingTimeout = 50 * time.Millisecond
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	tlsConfig := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsConfig.NextProtos = []string{"h2"}
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), tlsConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err = conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if conn.ConnectionState().NegotiatedProtocol != "h2" {
		t.Fatal("HTTP/2 not negotiated")
	}
	if _, err = io.WriteString(conn, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(conn, conn)
	if err = fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for _, field := range []hpack.HeaderField{{Name: ":method", Value: "POST"}, {Name: ":scheme", Value: "https"}, {Name: ":path", Value: "/"}, {Name: ":authority", Value: "example.test"}} {
		if err = enc.WriteField(field); err != nil {
			t.Fatal(err)
		}
	}
	if err = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("active stream not entered")
	}
	// Send only part of a HEADERS frame so the peer cannot answer a ping.
	if _, err = conn.Write([]byte{0, 0, 10, 1, 4, 0, 0, 0, 3, 0}); err != nil {
		t.Fatal(err)
	}
	sawPing := false
	for {
		frame, err := fr.ReadFrame()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatal("stalled HTTP/2 connection was not closed")
			}
			if !sawPing {
				t.Fatalf("closed before ping: %v", err)
			}
			break
		}
		if _, ok := frame.(*http2.PingFrame); ok {
			sawPing = true
		}
	}
}
