package handlers

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"io"

	"github.com/oorrwullie/routy/internal/models"
	"net"
	"testing"
	"time"
)

func TestParseClientHelloSNI(t *testing.T) {
	t.Parallel()

	serverName := "vault.example.com"
	clientHello, err := tlsClientHelloBytes(serverName)
	if err != nil {
		t.Fatalf("build ClientHello: %v", err)
	}

	got, err := peekClientHelloSNI(bufio.NewReader(bytes.NewReader(clientHello)))
	if err != nil {
		t.Fatalf("peekClientHelloSNI returned error: %v", err)
	}
	if got != serverName {
		t.Fatalf("SNI = %q, want %q", got, serverName)
	}
}

func TestNormalizeTCPAddress(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   string
		want string
	}{
		{in: "10.0.0.20", want: "10.0.0.20:443"},
		{in: "10.0.0.20:8443", want: "10.0.0.20:8443"},
		{in: "tls://vault.internal:443", want: "vault.internal:443"},
		{in: "tcp://vault.internal:8443", want: "vault.internal:8443"},
	}

	for _, tt := range tests {
		if got := normalizeTCPAddress(tt.in, "443"); got != tt.want {
			t.Fatalf("normalizeTCPAddress(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func tlsClientHelloBytes(serverName string) ([]byte, error) {
	clientConn, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()

	errCh := make(chan error, 1)
	go func() {
		conn := tls.Client(clientConn, &tls.Config{ServerName: serverName, InsecureSkipVerify: true})
		errCh <- conn.Handshake()
	}()

	buf := make([]byte, maxTLSClientHelloSize)
	_ = serverConn.SetReadDeadline(time.Now().Add(time.Second))
	n, err := serverConn.Read(buf)
	if err != nil {
		return nil, err
	}

	_ = serverConn.Close()
	// The server side is closed after capturing the ClientHello, so the
	// interrupted handshake must return an error.
	if err := <-errCh; err == nil {
		return nil, errors.New("unexpected completed TLS handshake")
	}
	return buf[:n], nil
}

func TestActiveTLSPassthroughShutdown(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = backend.Close() }()
	front, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = front.Close() }()
	const host = "shutdown.example.com"
	hello, err := tlsClientHelloBytes(host)
	if err != nil {
		t.Fatal(err)
	}
	r := &Routy{denyList: &models.DenyList{}}
	l := newTLSAdmissionListener(front, r, map[string]string{host: backend.Addr().String()}, 2, time.Second)
	defer func() { _ = l.Close() }()
	go func() {
		conn, err := l.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()
	client, err := net.DialTimeout("tcp", front.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	if _, err := client.Write(hello); err != nil {
		t.Fatal(err)
	}
	if err := backend.(*net.TCPListener).SetDeadline(time.Now().Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	peer, err := backend.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	if err := peer.SetDeadline(time.Now().Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(hello))
	if _, err := io.ReadFull(peer, got); err != nil || !bytes.Equal(got, hello) {
		t.Fatalf("passthrough handshake mismatch: %v", err)
	}
	_ = l.Close()
	done := make(chan struct{})
	go func() { l.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3*time.Second):
		t.Fatal("passthrough workers did not exit")
	}
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, conn := range []net.Conn{client, peer} {
		_, err := conn.Read(make([]byte, 1))
		var timeout net.Error
		if err == nil || (errors.As(err, &timeout) && timeout.Timeout()) {
			t.Fatalf("session socket not closed: %v", err)
		}
	}
}

func TestRelayTLSHalfClose(t *testing.T) {
	pair := func() (*net.TCPConn, *net.TCPConn) {
		t.Helper()
		l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Close() }()
		client, err := net.DialTCP("tcp", nil, l.Addr().(*net.TCPAddr))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = client.Close() })
		server, err := l.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = server.Close() })
		for _, conn := range []*net.TCPConn{client, server} {
			if err := conn.SetDeadline(time.Now().Add(3*time.Second)); err != nil {
				t.Fatal(err)
			}
		}
		return client, server
	}
	client, a := pair()
	backend, b := pair()
	done := make(chan struct{})
	go func() {
		relayTLS(&bufferedConn{Conn: a}, b, 3*time.Second, time.Second)
		close(done)
	}()
	if _, err := client.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	request, err := io.ReadAll(backend)
	if err != nil || string(request) != "request" {
		t.Fatalf("request: %q, %v", request, err)
	}
	if _, err := backend.Write([]byte("response")); err != nil {
		t.Fatal(err)
	}
	if err := backend.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(client)
	if err != nil || string(response) != "response" {
		t.Fatalf("response: %q, %v", response, err)
	}
	select {
	case <-done:
	case <-time.After(3*time.Second):
		t.Fatal("relay did not exit")
	}
}

func TestFragmentedClientHelloReplay(t *testing.T) {
	const host = "fragmented.example.com"
	hello, err := tlsClientHelloBytes(host)
	if err != nil { t.Fatal(err) }
	payload := hello[5:]
	for _, split := range []int{1, 3, 4, len(payload)/2} {
		var wire []byte
		for _, part := range [][]byte{payload[:split], payload[split:]} {
			wire = append(wire, 22, hello[1], hello[2], byte(len(part)>>8), byte(len(part)))
			wire = append(wire, part...)
		}
		reader := bufio.NewReaderSize(bytes.NewReader(wire), maxTLSClientHelloSize)
		got, err := peekClientHelloSNI(reader)
		if err != nil || got != host { t.Fatalf("split %d: SNI %q, err %v", split, got, err) }
		replayed, err := io.ReadAll(reader)
		if err != nil || !bytes.Equal(replayed, wire) { t.Fatalf("split %d: replay mismatch: %v", split, err) }
	}
}

func TestClientHelloAdmissionBounds(t *testing.T) {
	for _, wire := range [][]byte{
		{22, 3, 3, 0, 0},
		{22, 3, 3, 64, 1},
		{22, 3, 3, 0, 4, 1, 1, 0, 0},
		{22, 3, 3, 0, 4, 1, 0, 0, 10},
	} {
		if _, err := peekClientHelloSNI(bufio.NewReaderSize(bytes.NewReader(wire), maxTLSClientHelloSize)); err == nil {
			t.Fatalf("accepted invalid handshake %x", wire)
		}
	}
}
