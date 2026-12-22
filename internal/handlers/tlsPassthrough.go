package handlers

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/oorrwullie/routy/internal/identity"
	"github.com/oorrwullie/routy/internal/logging"
)

// Preserve TCP half-close through the buffered admission wrapper.
func (c *bufferedConn) CloseWrite() error {
	if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return c.Close()
}

const maxTLSClientHelloSize = 64 * 1024

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if c.reader != nil && c.reader.Buffered() > 0 {
		return c.reader.Read(p)
	}
	return c.Conn.Read(p)
}

const (
	defaultTLSAdmissionLimit   = 64
	defaultTLSAdmissionTimeout = 5 * time.Second
	defaultTLSSessionLimit     = 128
	defaultTLSSessionIdle      = 5 * time.Minute
	defaultTLSWriteTimeout     = 30 * time.Second
)

type hybridTLSListener struct {
	net.Listener
	routy             *Routy
	passthroughRoutes map[string]string

	timeout   time.Duration
	slots     chan struct{}
	sessions  chan struct{}
	ready     chan *bufferedConn
	done      chan struct{}
	startOnce sync.Once
	closeOnce sync.Once
	mu        sync.Mutex
	pending   map[net.Conn]struct{}
	active map[net.Conn]struct{}
	workers sync.WaitGroup
	ctx context.Context
	cancel context.CancelFunc
	acceptErr error
	closeErr  error
}

func (l *hybridTLSListener) Accept() (net.Conn, error) {
	l.startOnce.Do(func() { go l.run() })
	select {
	case conn := <-l.ready:
		// Claim ownership under the same lock that closes pending sockets.
		l.mu.Lock()
		defer l.mu.Unlock()
		select {
		case <-l.done:
			return nil, l.closedError()
		default:
			delete(l.pending, conn.Conn)
			return conn, nil
		}
	case <-l.done:
		l.mu.Lock()
		defer l.mu.Unlock()
		return nil, l.closedError()
	}
}

// closedError must be called with mu held.
func (l *hybridTLSListener) closedError() error {
	if l.acceptErr != nil {
		return l.acceptErr
	}
	return net.ErrClosed
}

func (l *hybridTLSListener) run() {
	var delay time.Duration
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			// Preserve recovery from transient accept errors, with bounded backoff.
			var temporary interface{ Temporary() bool }
			if errors.As(err, &temporary) && temporary.Temporary() {
				if delay == 0 {
					delay = 5 * time.Millisecond
				} else {
					delay = min(2*delay, time.Second)
				}
				select {
				case <-time.After(delay):
					continue
				case <-l.done:
					return
				}
			}
			l.mu.Lock()
			l.acceptErr = err
			l.mu.Unlock()
			_ = l.Close()
			return
		}
		delay = 0
		select {
		case l.slots <- struct{}{}:
			l.mu.Lock()
			select {
			case <-l.done:
				l.mu.Unlock()
				<-l.slots
				_ = conn.Close()
				return
			default:
				l.pending[conn] = struct{}{}
				l.workers.Add(1)
				l.mu.Unlock()
			}
			go l.classify(conn)
		default:
			// Do not queue unlimited connections or classification goroutines.
			_ = conn.Close()
		}
	}
}

func (l *hybridTLSListener) classify(conn net.Conn) {
	defer l.workers.Done()
	defer func() { <-l.slots }()
	// Own the socket until it is handed to the next stage.
	owned := true
	defer func() {
		if owned {
			l.mu.Lock()
			delete(l.pending, conn)
			_ = conn.Close()
			l.mu.Unlock()
		}
	}()
	if err := conn.SetReadDeadline(time.Now().Add(l.timeout)); err != nil {
		return
	}
	reader := bufio.NewReaderSize(conn, maxTLSClientHelloSize)
	sni, err := peekClientHelloSNI(reader)
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return
		}
		// Preserve existing TLS termination fallback; the admission path must
		// not depend on the availability of the event logger.
		l.routy.LogEvent(logging.EventLogMessage{
			Level:   "WARN",
			Caller:  "hybridTLSListener.classify()",
			Message: fmt.Sprintf("could not read TLS SNI from %s: %v", conn.RemoteAddr(), err),
		})
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return
	}

	buffered := &bufferedConn{Conn: conn, reader: reader}
	if target, ok := l.passthroughRoutes[strings.ToLower(sni)]; err == nil && ok {
		l.mu.Lock()
		defer l.mu.Unlock()
		select {
		case <-l.done:
			return
		default:
			// Commit the handoff before Close can close pending sockets.
			select {
			case l.sessions <- struct{}{}:
			default:
				return
			}
			delete(l.pending, conn)
			owned = false
			l.active[conn] = struct{}{}
			l.workers.Add(1)
			go func() {
				defer l.workers.Done()
				defer func() { <-l.sessions; l.mu.Lock(); delete(l.active, conn); l.mu.Unlock() }()
				l.routy.proxyTLSContext(l.ctx, buffered, sni, target)
			}()
			return
		}
	}
	select {
	case l.ready <- buffered:
		// Accept now owns the claim; until then Close owns the pending socket.
		owned = false
	case <-l.done:
	}
}

// Wait is separate from Close so callers can release admission-stage dependencies.
func (l *hybridTLSListener) Wait() { l.workers.Wait() }

func (l *hybridTLSListener) Close() error {
	l.closeOnce.Do(func() {
		l.mu.Lock()
		close(l.done)
		l.cancel()
		for conn := range l.active { _ = conn.Close() }
		for conn := range l.pending {
			_ = conn.Close()
			delete(l.pending, conn)
		}
		l.mu.Unlock()
		l.closeErr = l.Listener.Close()
	})
	return l.closeErr
}

func (r *Routy) getPassthroughRouteMap() map[string]string {
	routes := make(map[string]string)
	if r.routes == nil {
		return routes
	}

	for _, route := range r.routes.TLSRoutes {
		host := strings.ToLower(strings.TrimSpace(route.Host))
		target := strings.TrimSpace(route.Target)
		if host == "" || target == "" {
			continue
		}
		routes[host] = normalizeTCPAddress(target, "443")
	}

	return routes
}

func (r *Routy) proxyTLS(client net.Conn, sni, target string) {
	r.proxyTLSContext(context.Background(), client, sni, target)
}

func (r *Routy) proxyTLSContext(ctx context.Context, client net.Conn, sni, target string) {
	defer func() {
		_ = client.Close()
	}()

	if r.denyList.IsDenied(ipAddrFromNetAddr(client.RemoteAddr())) {
		return
	}

	backend, err := (&net.Dialer{Timeout: 10*time.Second}).DialContext(ctx, "tcp", target)
	if err != nil {
		r.tryTLSEvent(logging.EventLogMessage{
			Level: "ERROR", Caller: "proxyTLS()->net.DialTimeout()", Message: fmt.Sprintf("failed to connect TLS passthrough route %s -> %s: %v", sni, target, err),
		})
		return
	}
	defer func() {
		_ = backend.Close()
	}()

	r.tryTLSEvent(logging.EventLogMessage{
		Level: "INFO", Caller: "proxyTLS()", Message: fmt.Sprintf("TLS passthrough %s -> %s", sni, target),
	})

	relayTLS(client, backend, defaultTLSSessionIdle, defaultTLSWriteTimeout)
}

// Raw sessions must release their slot even when the event logger is unavailable.
func (r *Routy) tryTLSEvent(event logging.EventLogMessage) {
	r.LogEvent(event)
}

// One session-wide idle clock: traffic in either direction keeps the stream
// alive. The write timeout separately bounds a peer that stops consuming data.
func relayTLS(a, b net.Conn, idle, writeTimeout time.Duration) {
	var mu sync.Mutex
	last := time.Now()
	finished := false
	var timer *time.Timer
	closeBoth := func() { _ = a.Close(); _ = b.Close() }
	expire := func() {
		mu.Lock()
		defer mu.Unlock()
		if finished {
			return
		}
		if remaining := idle - time.Since(last); remaining > 0 {
			timer.Reset(remaining)
			return
		}
		closeBoth()
	}
	// Hold the lock so a very short idle timeout cannot run before assignment.
	mu.Lock()
	timer = time.AfterFunc(idle, expire)
	mu.Unlock()
	touch := func() { mu.Lock(); last = time.Now(); mu.Unlock() }
	var wg sync.WaitGroup
	copyStream := func(dst, src net.Conn) {
		defer wg.Done()
		if _, err := io.Copy(&tlsActivityWriter{dst, writeTimeout, touch}, src); err != nil {
			closeBoth()
			return
		}
		if half, ok := dst.(interface{ CloseWrite() error }); ok {
			if err := half.CloseWrite(); err != nil {
				closeBoth()
			}
		} else {
			closeBoth()
		}
	}
	wg.Add(2)
	go copyStream(a, b)
	go copyStream(b, a)
	wg.Wait()
	mu.Lock()
	finished = true
	timer.Stop()
	mu.Unlock()
}

type tlsActivityWriter struct {
	conn    net.Conn
	timeout time.Duration
	touch   func()
}

func (w *tlsActivityWriter) Write(p []byte) (int, error) {
	if err := w.conn.SetWriteDeadline(time.Now().Add(w.timeout)); err != nil {
		return 0, err
	}
	n, err := w.conn.Write(p)
	if n > 0 {
		w.touch()
	}
	return n, err
}

func ipAddrFromNetAddr(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	peer, err := identity.Peer(addr.String())
	if err != nil {
		return ""
	}
	return peer.String()
}

func normalizeTCPAddress(address, defaultPort string) string {
	address = strings.TrimSpace(address)
	address = strings.TrimPrefix(address, "tls://")
	address = strings.TrimPrefix(address, "tcp://")

	if _, _, err := net.SplitHostPort(address); err == nil {
		return address
	}
	return net.JoinHostPort(address, defaultPort)
}

func peekClientHelloSNI(reader *bufio.Reader) (string, error) {
	var handshake []byte
	offset := 0
	for {
		if offset+5 > maxTLSClientHelloSize {
			return "", fmt.Errorf("ClientHello exceeds admission limit")
		}
		header, err := reader.Peek(offset+5)
		if err != nil { return "", err }
		if header[offset] != 0x16 { return "", fmt.Errorf("not a TLS handshake record") }
		recordLen := int(binary.BigEndian.Uint16(header[offset+3:offset+5]))
		if recordLen == 0 || recordLen > 16384 || offset+5+recordLen > maxTLSClientHelloSize {
			return "", fmt.Errorf("invalid TLS record length %d", recordLen)
		}
		data, err := reader.Peek(offset+5+recordLen)
		if err != nil { return "", err }
		handshake = append(handshake, data[offset+5:]...)
		offset += 5+recordLen
		if len(handshake) >= 4 {
			if handshake[0] != 1 { return "", fmt.Errorf("not a ClientHello") }
			length := 4 + (int(handshake[1]) << 16) + (int(handshake[2]) << 8) + int(handshake[3])
			if length > maxTLSClientHelloSize { return "", fmt.Errorf("ClientHello exceeds admission limit") }
			if len(handshake) >= length { return parseClientHelloSNI(handshake) }
		}
	}
}

func parseClientHelloSNI(handshake []byte) (string, error) {
	if len(handshake) < 4 || handshake[0] != 0x01 {
		return "", fmt.Errorf("not a ClientHello")
	}

	handshakeLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
	if handshakeLen+4 > len(handshake) {
		return "", fmt.Errorf("incomplete ClientHello")
	}

	body := handshake[4 : 4+handshakeLen]
	if len(body) < 34 {
		return "", fmt.Errorf("ClientHello too short")
	}

	pos := 34 // protocol version + random
	if pos >= len(body) {
		return "", fmt.Errorf("missing session id")
	}
	sessionIDLen := int(body[pos])
	pos++
	pos += sessionIDLen
	if pos+2 > len(body) {
		return "", fmt.Errorf("missing cipher suites")
	}

	cipherSuitesLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2 + cipherSuitesLen
	if pos >= len(body) {
		return "", fmt.Errorf("missing compression methods")
	}

	compressionMethodsLen := int(body[pos])
	pos++
	pos += compressionMethodsLen
	if pos+2 > len(body) {
		return "", fmt.Errorf("missing extensions")
	}

	extensionsLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extensionsLen > len(body) {
		return "", fmt.Errorf("incomplete extensions")
	}

	extensions := body[pos : pos+extensionsLen]
	for len(extensions) >= 4 {
		extensionType := binary.BigEndian.Uint16(extensions[0:2])
		extensionLen := int(binary.BigEndian.Uint16(extensions[2:4]))
		extensions = extensions[4:]
		if extensionLen > len(extensions) {
			return "", fmt.Errorf("incomplete extension")
		}

		if extensionType == 0x0000 {
			return parseServerNameExtension(extensions[:extensionLen])
		}

		extensions = extensions[extensionLen:]
	}

	return "", fmt.Errorf("SNI not found")
}

func parseServerNameExtension(data []byte) (string, error) {
	if len(data) < 2 {
		return "", fmt.Errorf("server name extension too short")
	}

	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	data = data[2:]
	if listLen > len(data) {
		return "", fmt.Errorf("server name list incomplete")
	}
	data = data[:listLen]

	for len(data) >= 3 {
		nameType := data[0]
		nameLen := int(binary.BigEndian.Uint16(data[1:3]))
		data = data[3:]
		if nameLen > len(data) {
			return "", fmt.Errorf("server name incomplete")
		}
		if nameType == 0 {
			serverName := strings.ToLower(string(data[:nameLen]))
			if serverName == "" {
				return "", fmt.Errorf("empty server name")
			}
			return serverName, nil
		}
		data = data[nameLen:]
	}

	return "", fmt.Errorf("host_name SNI not found")
}

func newHybridTLSListener(listener net.Listener, routy *Routy) net.Listener {
	routes := routy.getPassthroughRouteMap()
	if len(routes) == 0 {
		return listener
	}
	return newTLSAdmissionListener(listener, routy, routes, defaultTLSAdmissionLimit, defaultTLSAdmissionTimeout)
}

func newTLSAdmissionListener(listener net.Listener, routy *Routy, routes map[string]string, limit int, timeout time.Duration) *hybridTLSListener {
	ctx, cancel := context.WithCancel(context.Background())
	return &hybridTLSListener{
		ctx: ctx, cancel: cancel, active: make(map[net.Conn]struct{}),
		Listener:          listener,
		routy:             routy,
		passthroughRoutes: routes,
		timeout:           timeout,
		slots:             make(chan struct{}, limit),
		sessions:          make(chan struct{}, defaultTLSSessionLimit),
		ready:             make(chan *bufferedConn),
		done:              make(chan struct{}),
		pending:           make(map[net.Conn]struct{}),
	}
}
