package handlers

import (
	"fmt"
	"encoding/base64"
	"strings"
	"context"
	"sync"
	"net/http"
	"time"

	"github.com/gorilla/websocket"
	"github.com/oorrwullie/routy/internal/identity"
	"github.com/oorrwullie/routy/internal/logging"
	"github.com/oorrwullie/routy/internal/models"
)

// wsHandleFunc handles WebSocket connections
func (r *Routy) wsHandleFunc(path models.Path) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, req *http.Request) {
		if !r.wsSessions.begin() { http.Error(w, "shutting down", http.StatusServiceUnavailable); return }
		defer r.wsSessions.workers.Done()
		ctx, cancel := context.WithCancel(req.Context())
		defer cancel()
		stop := context.AfterFunc(r.wsSessions.context(), cancel)
		defer stop()
		req, ok := r.admitClient(w, req)
		if !ok {
			return
		}

		r.logAccess(req)

		var upgrader = websocket.Upgrader{
			HandshakeTimeout: 10 * time.Second,
			CheckOrigin: func(r *http.Request) bool {
				return true
			},
		}

		if !validWebSocketHandshake(req) {
			http.Error(w, "invalid websocket handshake", http.StatusBadRequest)
			return
		}
		headers := req.Header.Clone()
		// The upstream dialer generates its own handshake headers.
		for _, name := range []string{"Connection", "Upgrade", "Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Extensions", "Sec-WebSocket-Protocol"} {
			headers.Del(name)
		}
		client, _ := identity.FromRequest(req)
		identity.SetForwarded(headers, req, client)
		offered := websocket.Subprotocols(req)
		dialer := *websocket.DefaultDialer
		dialer.Subprotocols = offered
		targetWs, response, err := dialer.DialContext(ctx, path.Target, headers)
		if err != nil {
			if response != nil && response.Body != nil { _ = response.Body.Close() }
			http.Error(w, "upstream websocket handshake failed", http.StatusBadGateway)
			msg := fmt.Sprintf("Error connecting to target server: %v", err)
			r.LogEvent(logging.EventLogMessage{
				Level:   "ERROR",
				Caller:  "handleWebSocket()->websocket.DefaultDialer.Dial()",
				Message: msg,
			})

			return
		}
		defer func() {
			_ = targetWs.Close()
		}()

		stopTarget := context.AfterFunc(ctx, func() { _ = targetWs.Close() })
		defer stopTarget()
		if selected := targetWs.Subprotocol(); selected != "" {
			valid := false
			for _, protocol := range offered {
				if protocol == selected { valid = true; break }
			}
			if !valid {
				http.Error(w, "invalid upstream websocket subprotocol", http.StatusBadGateway)
				return
			}
			upgrader.Subprotocols = []string{selected}
		}
		conn, err := upgrader.Upgrade(w, req, nil)
		if err != nil {
			msg := fmt.Sprintf("Error upgrading connection to WebSocket: %v", err)
			r.LogEvent(logging.EventLogMessage{
				Level:   "ERROR",
				Caller:  "handleWebSocket()->upgrader.Upgrade()",
				Message: msg,
			})

			return
		}
		defer func() {
			_ = conn.Close()
		}()

		stopClient := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stopClient()
		// Bidirectional proxy
		done := make(chan struct{})
		defer func() { _ = conn.Close(); _ = targetWs.Close(); <-done }()
		go func() {
			defer close(done)
			defer func() {
				_ = targetWs.Close()
			}()
			defer func() {
				_ = conn.Close()
			}()

			for {
				messageType, message, err := conn.ReadMessage()
				if err != nil {
					msg := fmt.Sprintf("Error receiving message from client: %v", err)
					r.LogEvent(logging.EventLogMessage{
						Level:   "ERROR",
						Caller:  "handleWebSocket()->conn.ReadMessage()",
						Message: msg,
					})

					return
				}

				err = targetWs.WriteMessage(messageType, message)
				if err != nil {
					msg := fmt.Sprintf("Error sending message to target server: %v", err)
					r.LogEvent(logging.EventLogMessage{
						Level:   "ERROR",
						Caller:  "handleWebSocket()->targetWs.WriteMessage()",
						Message: msg,
					})

					return
				}
			}
		}()

		for {
			messageType, message, err := targetWs.ReadMessage()
			if err != nil {
				msg := fmt.Sprintf("Error receiving message from target server: %v", err)
				r.LogEvent(logging.EventLogMessage{
					Level:   "ERROR",
					Caller:  "handleWebSocket()->targetWs.ReadMessage()",
					Message: msg,
				})

				return
			}

			err = conn.WriteMessage(messageType, message)
			if err != nil {
				msg := fmt.Sprintf("Error sending message to client: %v", err)
				r.LogEvent(logging.EventLogMessage{
					Level:   "ERROR",
					Caller:  "handleWebSocket()->conn.WriteMessage()",
					Message: msg,
				})

				return
			}
		}

	}
}

type websocketSessions struct {
	mu sync.Mutex
	workers sync.WaitGroup
	ctx context.Context
	cancel context.CancelFunc
	closed bool
}

func (s *websocketSessions) context() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx == nil { s.ctx, s.cancel = context.WithCancel(context.Background()) }
	return s.ctx
}

func (s *websocketSessions) begin() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed { return false }
	s.workers.Add(1)
	return true
}

func (s *websocketSessions) close() {
	s.mu.Lock()
	s.closed = true
	if s.ctx == nil { s.ctx, s.cancel = context.WithCancel(context.Background()) }
	s.cancel()
	s.mu.Unlock()
	s.workers.Wait()
}

func validWebSocketHandshake(req *http.Request) bool {
	if req.Method != http.MethodGet || !websocket.IsWebSocketUpgrade(req) {
		return false
	}
	versionOK := false
	for _, value := range req.Header.Values("Sec-WebSocket-Version") {
		for _, token := range strings.Split(value, ",") {
			if strings.TrimSpace(token) == "13" { versionOK = true }
		}
	}
	key, err := base64.StdEncoding.DecodeString(req.Header.Get("Sec-WebSocket-Key"))
	return versionOK && err == nil && len(key) == 16
}
