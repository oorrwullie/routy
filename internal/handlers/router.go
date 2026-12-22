package handlers

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/oorrwullie/routy/internal/identity"
	"github.com/oorrwullie/routy/internal/logging"
	"github.com/oorrwullie/routy/internal/models"

	"github.com/gorilla/mux"
)

// Routy is the main struct for the router
type Routy struct {
	accessLog      chan logging.AccessLogEntry
	eventLog       chan logging.EventLogMessage
	logState       logLifecycle
	denyList       *models.DenyList
	hostnames      []string
	routes         *models.Routes
	trustedProxies []netip.Prefix
	wsSessions websocketSessions
	transportOnce  sync.Once
	transports     map[string]*http.Transport
}

// NewRouty creates a new instance of the Routy struct
func NewRouty() (*Routy, error) {
	routes, err := models.GetDomainRoutes()
	if err != nil {
		return nil, err
	}

	trustedProxies, err := identity.ParseTrustedProxies(routes.TrustedProxies)
	if err != nil {
		return nil, err
	}
	denyList, err := models.GetDenyList()
	if err != nil {
		return nil, err
	}

	r := &Routy{
		denyList:       denyList,
		routes:         routes,
		trustedProxies: trustedProxies,
	}
	r.startLogging()
	return r, nil
}

// Route starts the routing process
func (r *Routy) Route() error {
	return r.RouteContext(context.Background())
}

// RouteContext owns the primary HTTP and HTTPS listeners.
func (r *Routy) RouteContext(ctx context.Context) error {
	router := mux.NewRouter()
	r.collectHostnames()
	certManager, err := r.getCertManager()
	if err != nil {
		return err
	}
	defer r.closeUpstreamTransports()

	plain, err := net.Listen("tcp", ":http")
	if err != nil {
		return err
	}
	defer func() { _ = plain.Close() }()
	secure, err := net.Listen("tcp", ":https")
	if err != nil {
		return err
	}
	defer func() { _ = secure.Close() }()
	tlsListener := newHybridTLSListener(secure, r)
	defer func() {
		_ = tlsListener.Close()
		if hybrid, ok := tlsListener.(*hybridTLSListener); ok { hybrid.Wait() }
	}()

	r.registerHTTPRoutes(router)
	httpServer := boundedHTTPServer("", certManager.HTTPHandler(nil))
	server := boundedHTTPServer("", router)
	server.TLSConfig = certManager.TLSConfig()
	listeners := []serverListener{{httpServer, plain, false}, {server, tlsListener, true}}
	wsMuxes := make(map[int]*http.ServeMux)
	for _, domain := range r.routes.Domains {
		paths := append([]models.Path(nil), domain.Paths...)
		for _, sd := range domain.Subdomains {
			paths = append(paths, sd.Paths...)
		}
		for _, path := range paths {
			if !path.Upgrade {
				continue
			}
			port := int(path.ListenPort)
			if wsMuxes[port] == nil {
				wsMuxes[port] = http.NewServeMux()
			}
			if err := registerWebSocketPattern(wsMuxes[port], path.Location, r.wsHandleFunc(path)); err != nil {
				return fmt.Errorf("websocket port %d: %w", port, err)
			}
		}
	}
	for port, handler := range wsMuxes {
		addr := fmt.Sprintf(":%d", port)
		listener, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		defer func() { _ = listener.Close() }()
		listeners = append(listeners, serverListener{boundedHTTPServer(addr, handler), listener, false})
	}
	defer r.wsSessions.close()
	return serveListeners(ctx, listeners)
}

// Preserve ServeMux path semantics and report invalid or conflicting patterns
// as startup errors rather than panicking.
func registerWebSocketPattern(m *http.ServeMux, pattern string, handler http.HandlerFunc) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("invalid websocket pattern %q: %v", pattern, recovered)
		}
	}()
	m.HandleFunc(pattern, handler)
	return nil
}

type serverListener struct {
	server *http.Server
	listener net.Listener
	tls bool
}

func serveListeners(ctx context.Context, listeners []serverListener) error {
	results := make(chan error, len(listeners))
	for _, entry := range listeners {
		go func() {
			if entry.tls {
				results <- entry.server.ServeTLS(entry.listener, "", "")
			} else {
				results <- entry.server.Serve(entry.listener)
			}
		}()
	}
	var first error
	remaining := len(listeners)
	select {
	case <-ctx.Done():
	case first = <-results:
		remaining--
	}
	drain, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	shutdown := make(chan error, len(listeners))
	for _, entry := range listeners {
		go func(s *http.Server) {
			err := s.Shutdown(drain)
			if err != nil {
				_ = s.Close()
			}
			shutdown <- err
		}(entry.server)
	}
	for i := 0; i < len(listeners); i++ {
		first = errors.Join(first, <-shutdown)
	}
	for i := 0; i < remaining; i++ {
		if err := <-results; !errors.Is(err, http.ErrServerClosed) {
			first = errors.Join(first, err)
		}
	}
	return first
}

func (r *Routy) collectHostnames() {
	r.hostnames = nil
	seen := make(map[string]struct{})

	for _, d := range r.routes.Domains {
		if len(d.Paths) != 0 {
			appendHostname(&r.hostnames, seen, d.Name)
		}
		for _, sd := range d.Subdomains {
			appendHostname(&r.hostnames, seen, fmt.Sprintf("%s.%s", sd.Name, d.Name))
		}
	}
}

func appendHostname(hostnames *[]string, seen map[string]struct{}, hostname string) {
	if hostname == "" {
		return
	}
	if _, ok := seen[hostname]; ok {
		return
	}
	seen[hostname] = struct{}{}
	*hostnames = append(*hostnames, hostname)
}

func (r *Routy) registerHTTPRoutes(router *mux.Router) {
	for _, domain := range r.routes.Domains {
		if len(domain.Paths) != 0 {
			sd := models.Subdomain{
				Name:  domain.Name,
				Paths: domain.Paths,
			}

			domain.Subdomains = append(domain.Subdomains, sd)
		}

		for _, sd := range domain.Subdomains {
			for _, path := range sd.Paths {
				if !path.Upgrade {
					r.handleHttp(router, domain, sd, path)
				}
			}
		}
	}
}

// Bound header reads (and net/http's TLS handshake) without imposing a
// total request or response deadline on legitimate streaming traffic.
func boundedHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr: addr, Handler: handler,
		ErrorLog:          logging.DiagnosticLogger(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		HTTP2:             &http.HTTP2Config{SendPingTimeout: 30 * time.Second, PingTimeout: 10 * time.Second, WriteByteTimeout: 30 * time.Second},
	}
}
