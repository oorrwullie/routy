package handlers

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestServeListenersLifecycle(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "cancel"
		if fail { name = "listener_failure" }
		t.Run(name, func(t *testing.T) {
			a, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil { t.Fatal(err) }
			defer func() { _ = a.Close() }()
			b, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil { t.Fatal(err) }
			defer func() { _ = b.Close() }()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
			done := make(chan error, 1)
			go func() {
				done <- serveListeners(ctx, []serverListener{
					{boundedHTTPServer("", handler), a, false},
					{boundedHTTPServer("", handler), b, false},
				})
			}()
			client := &http.Client{Timeout: 2*time.Second}
			defer client.CloseIdleConnections()
			for _, l := range []net.Listener{a,b} {
				resp, err := client.Get("http://"+l.Addr().String())
				if err != nil { t.Fatal(err) }
				_ = resp.Body.Close()
			}
			if fail { _ = a.Close() } else { cancel() }
			select {
			case err := <-done:
				if (err != nil) != fail { t.Fatalf("unexpected shutdown error: %v", err) }
			case <-time.After(3*time.Second):
				t.Fatal("servers did not shut down")
			}
			conn, err := net.DialTimeout("tcp", b.Addr().String(), time.Second)
			if err == nil { _ = conn.Close(); t.Fatal("peer listener remained open") }
		})
	}
}
