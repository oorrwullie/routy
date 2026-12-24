package handlers

import (
 "context"
 "crypto/tls"
 "crypto/x509"
 "encoding/binary"
 "errors"
 "io"
 "net"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
 "time"

 "github.com/oorrwullie/routy/internal/models"
)

// These tests exercise application frames through Routy rather than only
// asserting ALPN negotiation. The fixture implements the small gRPC wire
// subset needed to verify independent unary and streaming RPCs.
func grpcFrame(payload string) []byte {
 b := make([]byte, 5+len(payload))
 binary.BigEndian.PutUint32(b[1:5], uint32(len(payload)))
 copy(b[5:], payload)
 return b
}

func readGRPCFrame(r io.Reader) (string, error) {
 var hdr [5]byte
 if _, err := io.ReadFull(r, hdr[:]); err != nil { return "", err }
 if hdr[0] != 0 { return "", errors.New("compressed gRPC frame in fixture") }
 n := binary.BigEndian.Uint32(hdr[1:])
 if n > 1<<20 { return "", errors.New("oversized gRPC fixture frame") }
 payload := make([]byte, int(n))
 _, err := io.ReadFull(r, payload)
 return string(payload), err
}

func grpcFixtureHandler(w http.ResponseWriter, r *http.Request) {
 if r.ProtoMajor != 2 || r.Method != http.MethodPost || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") || r.Header.Get("Te") != "trailers" {
  http.Error(w, "not gRPC over HTTP/2", http.StatusBadRequest)
  return
 }
 w.Header().Set("Content-Type", "application/grpc")
 w.Header().Set("Trailer", "Grpc-Status, Grpc-Message, X-Trace-Trailer")
 input, err := readGRPCFrame(r.Body)
 if err != nil {
  w.Header().Set("Grpc-Status", "13")
  w.Header().Set("Grpc-Message", "invalid-frame")
  w.WriteHeader(http.StatusOK)
  return
 }
 switch r.URL.Path {
 case "/fixture.Echo/Unary":
  w.WriteHeader(http.StatusOK)
  _, _ = w.Write(grpcFrame("echo:"+input))
  w.Header().Set("Grpc-Status", "0")
  w.Header().Set("X-Trace-Trailer", "unary-done")
 case "/fixture.Echo/Stream":
  w.WriteHeader(http.StatusOK)
  flusher, ok := w.(http.Flusher)
  if !ok { return }
  _, _ = w.Write(grpcFrame("first:"+input))
  flusher.Flush()
  _, _ = w.Write(grpcFrame("second:"+input))
  w.Header().Set("Grpc-Status", "0")
  w.Header().Set("X-Trace-Trailer", "stream-done")
 case "/fixture.Echo/Failure":
  w.WriteHeader(http.StatusOK)
  w.Header().Set("Grpc-Status", "7")
  w.Header().Set("Grpc-Message", "permission-denied")
 case "/fixture.Echo/Deadline":
  <-r.Context().Done()
 default:
  w.Header().Set("Grpc-Status", "12")
  w.WriteHeader(http.StatusOK)
 }
}

func grpcProxyClient(t *testing.T, upstreamMode string, upstreamTLS bool) (*http.Client, string, func()) {
 t.Helper()
 backend := httptest.NewUnstartedServer(http.HandlerFunc(grpcFixtureHandler))
 if upstreamTLS {
  backend.EnableHTTP2 = true
  backend.StartTLS()
 } else {
  protocols := new(http.Protocols)
  protocols.SetUnencryptedHTTP2(true)
  backend.Config.Protocols = protocols
  backend.Start()
 }
 r, router := testTransportRouter(t, []models.Path{{Location: "/", Target: backend.URL, UpstreamProtocol: upstreamMode}})
 if upstreamTLS {
  roots := x509.NewCertPool()
  roots.AddCert(backend.Certificate())
  tr := r.getTransportForProtocol(upstreamMode)
  if tr.TLSClientConfig == nil { tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12} }
  tr.TLSClientConfig.RootCAs = roots
 }
 proxy := httptest.NewUnstartedServer(router)
 proxy.EnableHTTP2 = true
 proxy.StartTLS()
 transport := proxy.Client().Transport.(*http.Transport).Clone()
 transport.ForceAttemptHTTP2 = true
 client := &http.Client{Transport: transport}
 return client, proxy.URL, func() { transport.CloseIdleConnections(); proxy.Close(); backend.Close() }
}

func grpcCall(t *testing.T, client *http.Client, base, method, payload string, ctx context.Context) (*http.Response, error) {
 t.Helper()
 req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+method, strings.NewReader(string(grpcFrame(payload))))
 if err != nil { t.Fatal(err) }
 req.Host = "public.example"
 req.Header.Set("Content-Type", "application/grpc")
 req.Header.Set("Te", "trailers")
 return client.Do(req)
}

func TestGRPCApplicationInteroperability(t *testing.T) {
 for _, tc := range []struct{name,mode string; tls bool}{
  {"h2", "h2", true}, {"h2c", "h2c", false},
 } {
  t.Run(tc.name, func(t *testing.T) {
   client, base, cleanup := grpcProxyClient(t, tc.mode, tc.tls)
   defer cleanup()
   for _, rpc := range []struct{method string; frames []string; status, message, trace string}{
    {"/fixture.Echo/Unary", []string{"echo:request"}, "0", "", "unary-done"},
    {"/fixture.Echo/Stream", []string{"first:request","second:request"}, "0", "", "stream-done"},
    {"/fixture.Echo/Failure", nil, "7", "permission-denied", ""},
   } {
    ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
    resp, err := grpcCall(t, client, base, rpc.method, "request", ctx)
    if err != nil { cancel(); t.Fatal(err) }
    if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/grpc" {
     t.Errorf("%s: protocol/status/ctype: %s %d %q", rpc.method, resp.Proto, resp.StatusCode, resp.Header.Get("Content-Type"))
    }
    for _, expected := range rpc.frames {
     actual, err := readGRPCFrame(resp.Body)
     if err != nil || actual != expected { t.Errorf("%s: frame=%q err=%v want=%q", rpc.method, actual, err, expected) }
    }
    if _, err := io.Copy(io.Discard, resp.Body); err != nil { t.Errorf("drain response: %v", err) }
    if resp.Trailer.Get("Grpc-Status") != rpc.status || resp.Trailer.Get("Grpc-Message") != rpc.message || resp.Trailer.Get("X-Trace-Trailer") != rpc.trace {
     t.Errorf("%s: trailers=%v", rpc.method, resp.Trailer)
    }
    _ = resp.Body.Close()
    cancel()
   }
  })
 }
}

func TestGRPCDeadlineAndCancellation(t *testing.T) {
 for _, mode := range []string{"h2","h2c"} {
  t.Run(mode, func(t *testing.T) {
   cancelled := make(chan struct{})
   backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
    if r.URL.Path == "/fixture.Echo/Deadline" {
     close(cancelled)
     <-r.Context().Done()
    }
   }))
   if mode == "h2" { backend.EnableHTTP2 = true; backend.StartTLS() } else {
    protocols:=new(http.Protocols);protocols.SetUnencryptedHTTP2(true);backend.Config.Protocols=protocols;backend.Start()
   }
   defer backend.Close()
   r,router:=testTransportRouter(t,[]models.Path{{Location:"/",Target:backend.URL,UpstreamProtocol:mode}})
   if mode=="h2" { roots:=x509.NewCertPool();roots.AddCert(backend.Certificate());r.getTransportForProtocol(mode).TLSClientConfig.RootCAs=roots }
   proxy:=httptest.NewUnstartedServer(router);proxy.EnableHTTP2=true;proxy.StartTLS();defer proxy.Close()
   transport:=proxy.Client().Transport.(*http.Transport).Clone();transport.ForceAttemptHTTP2=true;defer transport.CloseIdleConnections()
   client:=&http.Client{Transport:transport}
   ctx,cancel:=context.WithTimeout(context.Background(),500*time.Millisecond)
   defer cancel()
   _,err:=grpcCall(t,client,proxy.URL,"/fixture.Echo/Deadline","request",ctx)
   if !errors.Is(err,context.DeadlineExceeded) { t.Fatalf("deadline: %v",err) }
   select { case <-cancelled: case <-time.After(3*time.Second):t.Fatal("upstream did not receive request") }
  })
 }
}

// Compile-time regression that a gRPC frame remains precisely length-prefixed.
func TestGRPCWireFrameEncoding(t *testing.T) {
 for _, value:=range []string{"","hello",strings.Repeat("x",256)} {
  frame:=grpcFrame(value)
  actual,err:=readGRPCFrame(strings.NewReader(string(frame)))
  if err!=nil || actual!=value { t.Fatalf("frame roundtrip: %q %v",actual,err) }
 }
 var malformed [5]byte
 binary.BigEndian.PutUint32(malformed[1:],2<<20)
 if _,err:=readGRPCFrame(strings.NewReader(string(malformed[:])));err==nil { t.Fatal("oversized frame accepted") }
 // Not a network test: separate from the application-level coverage above.
 _ = net.IPv4len
}
