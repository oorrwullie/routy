package handlers

import (
 "bufio"
 "bytes"
 "context"
 "encoding/json"
 "fmt"
 "io"
 "net/http"
 "net/http/httptest"
 "strings"
 "sync"
 "testing"
 "time"

 "github.com/oorrwullie/routy/internal/models"
)

// This is an application-level, stateful Streamable HTTP MCP peer, not the
// header-only transport fixture in streaming_test.go. It deliberately keeps
// the test self-contained and avoids adding an MCP runtime dependency.
type mcpMessage struct {
 JSONRPC string `json:"jsonrpc,omitempty"`
 ID json.RawMessage `json:"id,omitempty"`
 Method string `json:"method,omitempty"`
 Params json.RawMessage `json:"params,omitempty"`
 Result json.RawMessage `json:"result,omitempty"`
 Error *struct{Code int `json:"code"`; Message string `json:"message"`} `json:"error,omitempty"`
}

func mcpJSONResult(id json.RawMessage, value any) []byte {
 result, _ := json.Marshal(value)
 b, _ := json.Marshal(mcpMessage{JSONRPC:"2.0", ID:id, Result:result})
 return b
}

func mcpJSONCall(id int,method string,params string) []byte {
 return []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":%s}`,id,method,params))
}

func TestMCPApplicationLifecycle(t *testing.T) {
 const session="mcp-session-1"
 const protocol="2025-06-18"
 cancelled:=make(chan struct{})
 var cancelOnce sync.Once
 var mu sync.Mutex
 initialized:=false
 terminated:=false
 backend:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  w.Header().Set("Mcp-Protocol-Version",protocol)
  w.Header().Set("Cache-Control","no-cache")
  if r.Method==http.MethodPost {
   if r.Header.Get("Authorization")!="Bearer test-secret" { http.Error(w,"unauthorized",http.StatusUnauthorized);return }
   var msg mcpMessage
   if err:=json.NewDecoder(r.Body).Decode(&msg);err!=nil { http.Error(w,"malformed JSON",http.StatusBadRequest);return }
   mu.Lock()
   initState,termState:=initialized,terminated
   mu.Unlock()
   if termState { http.Error(w,"session closed",http.StatusNotFound);return }
   if msg.Method!="initialize" && (r.Header.Get("Mcp-Session-Id")!=session || r.Header.Get("Mcp-Protocol-Version")!=protocol) {http.Error(w,"session/version mismatch",http.StatusBadRequest);return}
   switch msg.Method {
   case "initialize":
    var params struct{ ProtocolVersion string `json:"protocolVersion"` }
    if err:=json.Unmarshal(msg.Params,&params);err!=nil || params.ProtocolVersion!=protocol {http.Error(w,"bad negotiation",http.StatusBadRequest);return}
    w.Header().Set("Mcp-Session-Id",session)
    w.Header().Set("Content-Type","application/json")
    _,_=w.Write(mcpJSONResult(msg.ID,map[string]any{"protocolVersion":protocol,"capabilities":map[string]any{"tools":map[string]any{}},"serverInfo":map[string]any{"name":"fixture","version":"1.0.0"}}))
   case "notifications/initialized":
    mu.Lock(); initialized=true;mu.Unlock()
    w.WriteHeader(http.StatusAccepted)
   case "tools/list":
    if !initState {http.Error(w,"not initialized",http.StatusConflict);return}
    w.Header().Set("Content-Type","application/json")
    _,_=w.Write(mcpJSONResult(msg.ID,map[string]any{"tools":[]any{map[string]any{"name":"echo","description":"echoes input","inputSchema":map[string]any{"type":"object","properties":map[string]any{"text":map[string]any{"type":"string"}}}}}}))
   case "tools/call":
    if !initState {http.Error(w,"not initialized",http.StatusConflict);return}
    var params struct {Name string `json:"name"`; Arguments struct{Text string `json:"text"`} `json:"arguments"`}
    if err:=json.Unmarshal(msg.Params,&params);err!=nil || params.Name!="echo" {http.Error(w,"unknown tool",http.StatusBadRequest);return}
    w.Header().Set("Content-Type","text/event-stream")
    w.Header().Set("X-Accel-Buffering","no")
    w.WriteHeader(http.StatusOK)
    flusher,ok:=w.(http.Flusher);if !ok {return}
    _,_=fmt.Fprint(w,"event: message\n")
    _,_=fmt.Fprintf(w,"data: %s\n\n",mcpJSONResult(msg.ID,map[string]any{"content":[]any{map[string]string{"type":"text","text":params.Arguments.Text}}}))
    flusher.Flush()
   default: http.Error(w,"unknown method",http.StatusNotFound)
   }
   return
  }
  if r.Header.Get("Mcp-Session-Id")!=session || r.Header.Get("Mcp-Protocol-Version")!=protocol {http.Error(w,"session/version mismatch",http.StatusBadRequest);return}
  switch r.Method {
  case http.MethodGet:
   if r.Header.Get("Accept")!="text/event-stream" {http.Error(w,"accept SSE",http.StatusNotAcceptable);return}
   w.Header().Set("Content-Type","text/event-stream")
   _,_=io.WriteString(w,": connected\n\n")
   w.(http.Flusher).Flush()
   <-r.Context().Done()
   cancelOnce.Do(func(){close(cancelled)})
  case http.MethodDelete:
   mu.Lock();terminated=true;mu.Unlock()
   w.WriteHeader(http.StatusNoContent)
  default: http.Error(w,"bad method",http.StatusMethodNotAllowed)
  }
 }))
 defer backend.Close()
 _,router:=testTransportRouter(t,[]models.Path{{Location:"/mcp",Target:backend.URL}})
 proxy:=httptest.NewServer(router)
 defer proxy.Close()
 client:=&http.Client{Timeout:5*time.Second}
 makeRequest:=func(ctx context.Context,method string,body []byte) (*http.Response,error){
  req,err:=http.NewRequestWithContext(ctx,method,proxy.URL+"/mcp",bytes.NewReader(body))
  if err!=nil{return nil,err}
  req.Host="public.example"
  req.Header.Set("Authorization","Bearer test-secret")
  req.Header.Set("Mcp-Protocol-Version",protocol)
  switch method {
  case http.MethodPost:
   req.Header.Set("Content-Type","application/json")
   req.Header.Set("Accept","application/json, text/event-stream")
  case http.MethodGet:
   req.Header.Set("Accept","text/event-stream")
  }
  if method!=http.MethodPost || !bytes.Contains(body,[]byte(`"method":"initialize"`)) {req.Header.Set("Mcp-Session-Id",session)}
  return client.Do(req)
 }
 checkJSON:=func(resp *http.Response, wantID string) map[string]json.RawMessage {
  t.Helper()
  defer func(){ _ = resp.Body.Close() }()
  if resp.StatusCode!=http.StatusOK { t.Fatalf("unexpected HTTP status %d",resp.StatusCode) }
  var out map[string]json.RawMessage
  if err:=json.NewDecoder(resp.Body).Decode(&out);err!=nil {t.Fatal(err)}
  if string(out["id"])!=wantID || string(out["jsonrpc"])!=`"2.0"` {t.Fatalf("bad JSON-RPC envelope: %s",out)}
  return out
 }
 init,err:=makeRequest(context.Background(),http.MethodPost,mcpJSONCall(1,"initialize",`{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"routy-test","version":"1"}}`))
 if err!=nil {t.Fatal(err)}
 if init.Header.Get("Mcp-Session-Id")!=session {t.Fatalf("session header lost: %v",init.Header)}
 initReply:=checkJSON(init,"1")
 var negotiated struct{ProtocolVersion string `json:"protocolVersion"`}
 if err:=json.Unmarshal(initReply["result"],&negotiated);err!=nil || negotiated.ProtocolVersion!=protocol {t.Fatalf("negotiation: %v %v",negotiated,err)}
 resp,err:=makeRequest(context.Background(),http.MethodPost,[]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
 if err!=nil {t.Fatal(err)}
 _=resp.Body.Close()
 if resp.StatusCode!=http.StatusAccepted {t.Fatalf("initialized status: %d",resp.StatusCode)}
 resp,err=makeRequest(context.Background(),http.MethodPost,mcpJSONCall(2,"tools/list",`{}`))
 if err!=nil {t.Fatal(err)}
 listed:=checkJSON(resp,"2")
 if !bytes.Contains(listed["result"],[]byte(`"echo"`)) {t.Fatalf("tool discovery: %s",listed["result"])}
 resp,err=makeRequest(context.Background(),http.MethodPost,mcpJSONCall(3,"tools/call",`{"name":"echo","arguments":{"text":"through Routy"}}`))
 if err!=nil {t.Fatal(err)}
 if resp.StatusCode!=200 || !strings.HasPrefix(resp.Header.Get("Content-Type"),"text/event-stream") {t.Fatalf("tool stream: status=%d type=%q",resp.StatusCode,resp.Header.Get("Content-Type"))}
 scanner:=bufio.NewScanner(resp.Body)
 var eventData []byte
 for scanner.Scan(){line:=scanner.Text();if strings.HasPrefix(line,"data: "){eventData=[]byte(strings.TrimPrefix(line,"data: "));break}}
 _=resp.Body.Close()
 if err:=scanner.Err();err!=nil {t.Fatal(err)}
 var event mcpMessage
 if err:=json.Unmarshal(eventData,&event);err!=nil || string(event.ID)!="3" || !bytes.Contains(event.Result,[]byte("through Routy")) {t.Fatalf("streamed result: %s %v",eventData,err)}
 ctx,cancel:=context.WithCancel(context.Background())
 resp,err=makeRequest(ctx,http.MethodGet,nil)
 if err!=nil {cancel();t.Fatal(err)}
 if resp.StatusCode!=200 {cancel();t.Fatalf("SSE status: %d",resp.StatusCode)}
 if _,err:=bufio.NewReader(resp.Body).ReadString('\n');err!=nil {cancel();t.Fatal(err)}
 _=resp.Body.Close()
 cancel()
 select{case <-cancelled:case <-time.After(3*time.Second):t.Fatal("SSE cancellation did not reach MCP server")}
 resp,err=makeRequest(context.Background(),http.MethodDelete,nil)
 if err!=nil {t.Fatal(err)}
 _=resp.Body.Close()
 if resp.StatusCode!=http.StatusNoContent {t.Fatalf("termination status: %d",resp.StatusCode)}
 resp,err=makeRequest(context.Background(),http.MethodPost,mcpJSONCall(4,"tools/list",`{}`))
 if err!=nil {t.Fatal(err)}
 _=resp.Body.Close()
 if resp.StatusCode!=http.StatusNotFound {t.Fatalf("terminated session still available: %d",resp.StatusCode)}
}
