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
