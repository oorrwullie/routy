package handlers

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/oorrwullie/routy/internal/models"
)

func TestMCPStreamingTransport(t *testing.T) {
	cancelled := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Mcp-Session-Id") != "fixture" || r.Header.Get("Authorization") != "Bearer fixture" || r.Header.Get("Mcp-Protocol-Version") != "2025-06-18" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.Method {
		case http.MethodGet:
			defer close(cancelled)
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprint(w, "data: hello\n\n")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case http.MethodPost:
			w.Header().Set("Mcp-Session-Id", "fixture")
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, "{}")
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer backend.Close()
	_, router := testTransportRouter(t, []models.Path{{Location: "/mcp", Target: backend.URL}})
	proxy := httptest.NewServer(router)
	defer proxy.Close()
	client := proxy.Client()
	client.Timeout = 5 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, method := range []string{http.MethodPost, http.MethodGet, http.MethodDelete} {
		req, err := http.NewRequestWithContext(ctx, method, proxy.URL+"/mcp", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "public.example"
		req.Header.Set("Mcp-Session-Id", "fixture")
		req.Header.Set("Mcp-Protocol-Version", "2025-06-18")
		req.Header.Set("Authorization", "Bearer fixture")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		switch method {
		case http.MethodPost:
			if resp.StatusCode != 200 || resp.Header.Get("Mcp-Session-Id") != "fixture" {
				t.Errorf("POST status or session header: %d", resp.StatusCode)
			}
		case http.MethodGet:
			line, err := bufio.NewReader(resp.Body).ReadString('\n')
			if resp.StatusCode != 200 || err != nil || line != "data: hello\n" {
				t.Errorf("SSE: %d %q %v", resp.StatusCode, line, err)
			}
		case http.MethodDelete:
			if resp.StatusCode != 204 {
				t.Errorf("DELETE: %d", resp.StatusCode)
			}
		}
		_ = resp.Body.Close()
	}
	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream SSE request was not cancelled")
	}
}
