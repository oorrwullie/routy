package handlers

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oorrwullie/routy/internal/logging"
	"github.com/oorrwullie/routy/internal/models"
)

type acceptedSignalListener struct {
	net.Listener
	accepted chan struct{}
}

func (l *acceptedSignalListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e == nil {
		select {
		case l.accepted <- struct{}{}:
		default:
		}
	}
	return c, e
}

func TestAdmissionIndependentClients(t *testing.T) {
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = listener.Close() }()
	raw := &acceptedSignalListener{Listener: listener, accepted: make(chan struct{}, 2)}
	h := newTLSAdmissionListener(raw, &Routy{eventLog: make(chan logging.EventLogMessage, 4)}, map[string]string{"unused.example": "127.0.0.1:1"}, 4, time.Second)
	defer func() { _ = h.Close() }()
	done := make(chan net.Conn, 1)
	go func() { conn, _ := h.Accept(); done <- conn }()
	slow, e := net.Dial("tcp", listener.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = slow.Close() }()
	select {
	case <-raw.accepted:
	case <-time.After(time.Second):
		t.Fatal("first accept not entered")
	}
	healthy, e := net.Dial("tcp", listener.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = healthy.Close() }()
	hello, e := tlsClientHelloBytes("routy.test")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = healthy.Write(hello); e != nil {
		t.Fatal(e)
	}
	select {
	case c := <-done:
		if c == nil {
			t.Fatal("accept returned nil")
		}
		_ = c.Close()
	case <-time.After(500 * time.Millisecond):
		_ = slow.Close()
		select {
		case c := <-done:
			if c != nil {
				_ = c.Close()
			}
		case <-time.After(time.Second):
		}
		t.Fatal("healthy ClientHello not admitted independently of incomplete connection")
	}
}

func TestAdmissionNoPassthroughUsesRawListener(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	if got := newHybridTLSListener(raw, &Routy{}); got != raw {
		t.Fatal("expected original listener without passthrough")
	}
}

func TestAdmissionLimitTimeoutAndRecovery(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := newTLSAdmissionListener(raw, &Routy{}, nil, 1, 300*time.Millisecond)
	defer func() { _ = h.Close() }()
	accepted := make(chan net.Conn, 1)
	go func() { c, _ := h.Accept(); accepted <- c }()
	dial := func() net.Conn {
		c, err := net.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	first := dial()
	waitFor := func(condition func() bool) {
		t.Helper()
		deadline := time.After(time.Second)
		for !condition() {
			select {
			case <-deadline:
				t.Fatal("condition not reached")
			case <-time.After(time.Millisecond):
			}
		}
	}
	waitFor(func() bool { return len(h.slots) == 1 })
	excess := dial()
	for _, c := range []net.Conn{excess, first} {
		if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := c.Read(b[:]); err == nil {
			t.Fatal("expected closed connection")
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("connection was not closed")
		}
	}
	waitFor(func() bool { return len(h.slots) == 0 })
	healthy := dial()
	hello, err := tlsClientHelloBytes("routy.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = healthy.Write(hello); err != nil {
		t.Fatal(err)
	}
	select {
	case c := <-accepted:
		if c == nil {
			t.Fatal("accept failed")
		}
		defer func() { _ = c.Close() }()
		if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(hello))
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, hello) {
			t.Fatalf("buffered hello mismatch: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("healthy admission did not recover")
	}
}

func TestAdmissionCloseReclaimsPending(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := newTLSAdmissionListener(raw, &Routy{}, nil, 2, time.Minute)
	defer func() { _ = h.Close() }()
	done := make(chan error, 1)
	go func() { _, err := h.Accept(); done <- err }()
	c, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	end := time.After(time.Second)
	for len(h.slots) == 0 {
		select {
		case <-end:
			t.Fatal("not admitted")
		case <-time.After(time.Millisecond):
		}
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("accept succeeded after close")
		}
	case <-time.After(time.Second):
		t.Fatal("accept blocked")
	}
	if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := c.Read(b[:]); err == nil {
		t.Fatal("expected closure")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("pending connection leaked")
	}
}

func TestAdmissionMalformedFallbackWithoutLogger(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := newTLSAdmissionListener(raw, &Routy{}, nil, 2, time.Second)
	defer func() { _ = h.Close() }()
	done := make(chan net.Conn, 1)
	go func() { c, _ := h.Accept(); done <- c }()
	c, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err = c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		if got == nil {
			t.Fatal("fallback failed")
		}
		defer func() { _ = got.Close() }()
		if err := got.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 5)
		if _, err := io.ReadFull(got, b); err != nil || string(b) != "hello" {
			t.Fatalf("fallback data: %q, %v", b, err)
		}
	case <-time.After(time.Second):
		t.Fatal("fallback blocked without logger")
	}
}

func TestAdmissionPassthroughPreservesClientHello(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = backend.Close() }()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &Routy{denyList: &models.DenyList{}, eventLog: make(chan logging.EventLogMessage, 4)}
	h := newTLSAdmissionListener(raw, r, map[string]string{"passthrough.test": backend.Addr().String()}, 2, time.Second)
	defer func() { _ = h.Close() }()
	accepted := make(chan net.Conn, 1)
	go func() { c, _ := h.Accept(); accepted <- c }()
	client, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	hello, err := tlsClientHelloBytes("passthrough.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.Write(hello); err != nil {
		t.Fatal(err)
	}
	if err := backend.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	b, err := backend.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	if err = b.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(hello))
	if _, err = io.ReadFull(b, got); err != nil || !bytes.Equal(got, hello) {
		t.Fatalf("passthrough hello mismatch: %v", err)
	}
	select {
	case c := <-accepted:
		if c != nil {
			_ = c.Close()
		}
		t.Fatal("passthrough reached HTTPS accept")
	default:
	}
}

// signalClearedConn lets a test stop a completed classifier before handoff.
type signalClearedConn struct {
	net.Conn
	cleared chan struct{}
	resume  chan struct{}
}

func (c *signalClearedConn) SetReadDeadline(deadline time.Time) error {
	err := c.Conn.SetReadDeadline(deadline)
	if deadline.IsZero() {
		close(c.cleared)
		<-c.resume
	}
	return err
}

type oneConnListener struct {
	net.Listener
	conn net.Conn
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	if l.conn != nil {
		conn := l.conn
		l.conn = nil
		return conn, nil
	}
	return l.Listener.Accept()
}

func TestAdmissionCloseDuringCompletedClassification(t *testing.T) {
	for _, passthrough := range []bool{false, true} {
		name := "termination"
		if passthrough {
			name = "passthrough"
		}
		t.Run(name, func(t *testing.T) {
			raw, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			client, server := net.Pipe()
			defer func() { _ = client.Close() }()
			wrapped := &signalClearedConn{Conn: server, cleared: make(chan struct{}), resume: make(chan struct{})}
			routes := map[string]string{}
			if passthrough {
				routes["routy.test"] = "127.0.0.1:1"
			}
			h := newTLSAdmissionListener(&oneConnListener{Listener: raw, conn: wrapped}, &Routy{}, routes, 1, time.Second)
			defer func() { _ = h.Close() }()
			defer close(wrapped.resume)
			result := make(chan error, 1)
			go func() {
				c, e := h.Accept()
				if c != nil {
					_ = c.Close()
				}
				result <- e
			}()
			hello, err := tlsClientHelloBytes("routy.test")
			if err != nil {
				t.Fatal(err)
			}
			if err = client.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err = client.Write(hello); err != nil {
				t.Fatal(err)
			}
			select {
			case <-wrapped.cleared:
			case <-time.After(time.Second):
				t.Fatal("classification did not complete")
			}
			if err = client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if err = h.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case err = <-result:
				if !errors.Is(err, net.ErrClosed) {
					t.Fatalf("expected listener closed: %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("Accept did not return")
			}
			var b [1]byte
			if _, err = client.Read(b[:]); !errors.Is(err, io.EOF) {
				t.Fatalf("pending classified connection not closed: %v", err)
			}
		})
	}
}

type temporaryAcceptError struct{}

func (temporaryAcceptError) Error() string   { return "temporary accept error" }
func (temporaryAcceptError) Temporary() bool { return true }

type errorThenListener struct {
	net.Listener
	first error
	calls atomic.Int32
}

func (l *errorThenListener) Accept() (net.Conn, error) {
	if l.calls.Add(1) == 1 {
		return nil, l.first
	}
	return l.Listener.Accept()
}

func TestAdmissionAcceptErrors(t *testing.T) {
	t.Run("temporary", func(t *testing.T) {
		raw, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		wrapped := &errorThenListener{Listener: raw, first: temporaryAcceptError{}}
		h := newTLSAdmissionListener(wrapped, &Routy{}, nil, 1, time.Second)
		defer func() { _ = h.Close() }()
		done := make(chan net.Conn, 1)
		go func() { c, _ := h.Accept(); done <- c }()
		client, err := net.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = client.Close() }()
		hello, err := tlsClientHelloBytes("routy.test")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = client.Write(hello); err != nil {
			t.Fatal(err)
		}
		select {
		case c := <-done:
			if c == nil {
				t.Fatal("temporary error terminated listener")
			}
			_ = c.Close()
		case <-time.After(time.Second):
			t.Fatal("temporary error recovery blocked")
		}
	})
	t.Run("terminal", func(t *testing.T) {
		raw, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		want := errors.New("terminal accept error")
		h := newTLSAdmissionListener(&errorThenListener{Listener: raw, first: want}, &Routy{}, nil, 1, time.Second)
		defer func() { _ = h.Close() }()
		if c, err := h.Accept(); c != nil || !errors.Is(err, want) {
			t.Fatalf("terminal error not propagated: %v", err)
		}
	})
}

// A receiver may be scheduled after reading ready but before committing the
// handoff in Accept. Closing the listener must still own that socket.
func TestAdmissionUnclaimedReadySocketCloses(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := newTLSAdmissionListener(raw, &Routy{}, nil, 1, time.Second)
	defer func() { _ = h.Close() }()
	h.startOnce.Do(func() { go h.run() })
	client, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	hello, err := tlsClientHelloBytes("routy.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.Write(hello); err != nil {
		t.Fatal(err)
	}
	select {
	case c := <-h.ready:
		h.mu.Lock()
		_, tracked := h.pending[c.Conn]
		h.mu.Unlock()
		if !tracked {
			_ = c.Close()
			t.Fatal("ready socket was removed before ownership claim")
		}
	case <-time.After(time.Second):
		t.Fatal("classification did not deliver")
	}
	if err = client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err = h.Close(); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err = client.Read(b[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("unclaimed socket not closed: %v", err)
	}
}
