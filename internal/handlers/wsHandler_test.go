package handlers

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/oorrwullie/routy/internal/models"
)

func TestWebSocketPreservesMessageTypes(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, req, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		for {
			kind, payload, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if err := conn.WriteMessage(kind, payload); err != nil {
				return
			}
		}
	}))
	defer upstream.Close()

	r := &Routy{denyList: &models.DenyList{}}
	proxy := httptest.NewServer(http.HandlerFunc(r.wsHandleFunc(models.Path{
		Target: "ws" + strings.TrimPrefix(upstream.URL, "http"),
	})))
	defer proxy.Close()

	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(proxy.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		kind    int
		payload []byte
	}{
		{websocket.TextMessage, []byte("hello")},
		{websocket.BinaryMessage, []byte{0, 255, 128, 42}},
	} {
		if err := conn.WriteMessage(tc.kind, tc.payload); err != nil {
			t.Fatal(err)
		}
		kind, payload, err := conn.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		if kind != tc.kind || !bytes.Equal(payload, tc.payload) {
			t.Fatalf("got type %d payload %x; want type %d payload %x", kind, payload, tc.kind, tc.payload)
		}
	}
}

func TestWebSocketSessionShutdown(t *testing.T) {
	upstreamDone := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, req, nil)
		if err != nil {
			return
		}
		defer close(upstreamDone)
		defer func() { _ = conn.Close() }()
		if err := conn.WriteMessage(websocket.TextMessage, []byte("ready")); err != nil {
			return
		}
		_, _, _ = conn.ReadMessage()
	}))
	defer upstream.Close()
	r := &Routy{denyList: &models.DenyList{}}
	proxy := httptest.NewServer(http.HandlerFunc(r.wsHandleFunc(models.Path{
		Target: "ws" + strings.TrimPrefix(upstream.URL, "http"),
	})))
	defer proxy.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(proxy.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := conn.ReadMessage(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		r.wsSessions.close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("session shutdown blocked")
	}
	select {
	case <-upstreamDone:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream session remained open")
	}
	if _, _, err := conn.ReadMessage(); err == nil {
		t.Fatal("client session remained open")
	}
	if r.wsSessions.begin() {
		r.wsSessions.workers.Done()
		t.Fatal("accepted session after shutdown")
	}
}

func TestWebSocketSubprotocolNegotiation(t *testing.T) {
	for _, selected := range []string{"second", ""} {
		t.Run("selected="+selected, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				u := websocket.Upgrader{}
				if selected != "" { u.Subprotocols = []string{selected} }
				c, err := u.Upgrade(w, req, nil)
				if err != nil { return }
				defer func() { _ = c.Close() }()
				_, _, _ = c.ReadMessage()
			}))
			defer upstream.Close()
			r := &Routy{denyList: &models.DenyList{}}
			proxy := httptest.NewServer(http.HandlerFunc(r.wsHandleFunc(models.Path{Target: "ws"+strings.TrimPrefix(upstream.URL, "http")})))
			defer proxy.Close()
			dialer := websocket.Dialer{Subprotocols: []string{"first", "second"}, HandshakeTimeout: 3*time.Second}
			c, _, err := dialer.Dial("ws"+strings.TrimPrefix(proxy.URL, "http"), nil)
			if err != nil { t.Fatal(err) }
			defer func() { _ = c.Close() }()
			if got := c.Subprotocol(); got != selected { t.Fatalf("subprotocol = %q, want %q", got, selected) }
		})
	}
}

func TestWebSocketRejectsMalformedBeforeDial(t *testing.T) {
	called := make(chan struct{}, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called <- struct{}{}
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer upstream.Close()
	r := &Routy{denyList: &models.DenyList{}}
	handler := r.wsHandleFunc(models.Path{Target: "ws"+strings.TrimPrefix(upstream.URL, "http")})
	for _, invalid := range []string{"method", "upgrade", "version", "key"} {
		req := httptest.NewRequest(http.MethodGet, "/socket", nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Version", "13")
		req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		switch invalid {
		case "method": req.Method = http.MethodPost
		case "upgrade": req.Header.Del("Upgrade")
		case "version": req.Header.Set("Sec-WebSocket-Version", "12")
		case "key": req.Header.Set("Sec-WebSocket-Key", "invalid")
		}
		w := httptest.NewRecorder()
		handler(w, req)
		if w.Code != http.StatusBadRequest { t.Fatalf("%s: status %d", invalid, w.Code) }
		select {
		case <-called: t.Fatalf("%s: upstream contacted", invalid)
		default:
		}
	}
}
