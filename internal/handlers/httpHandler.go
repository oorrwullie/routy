package handlers

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"

	"github.com/gorilla/mux"
	"github.com/oorrwullie/routy/internal/identity"
	"github.com/oorrwullie/routy/internal/logging"
	"github.com/oorrwullie/routy/internal/models"
	"golang.org/x/net/http/httpguts"
)

func (r *Routy) handleHttp(router *mux.Router, domain models.Domain, sd models.Subdomain, path models.Path) {
	targetURL, err := url.Parse(path.Target)
	if err != nil {
		msg := fmt.Sprintf("failed to parse target URL for subdomain %s path %s: %v\n", sd.Name, path.Location, err)
		r.LogEvent(logging.EventLogMessage{
			Level:   "ERROR",
			Caller:  "Route()->url.Parse()",
			Message: msg,
		})

		return
	}

	host := domain.Name
	if sd.Name != domain.Name {
		host = fmt.Sprintf("%s.%s", sd.Name, domain.Name)
	}

	transport := r.getTransportForProtocol(path.UpstreamProtocol)
	if transport == nil {
		r.LogEvent(logging.EventLogMessage{Level: "ERROR", Caller: "handleHttp", Message: "invalid upstream protocol"})
		return
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(req *httputil.ProxyRequest) {
			client, _ := identity.FromRequest(req.In)
			identity.SetForwarded(req.Out.Header, req.In, client)
			req.SetURL(targetURL)
			// Keep the public HTTP authority without changing upstream TLS identity.
			req.Out.Host = host
		},
		Transport: transport,
		ErrorLog:  logging.DiagnosticLogger(),
		ModifyResponse: func(resp *http.Response) error {
			if sd.CORS != nil {
				stripCORSHeaders(resp.Header)
				stripCORSHeaders(resp.Trailer)
				if resp.StatusCode != http.StatusSwitchingProtocols && resp.Body != nil {
					resp.Body = &corsTrailerBody{ReadCloser: resp.Body, trailer: func() http.Header { return resp.Trailer }}
				}
			}
			return nil
		},
	}

	subdomainRouter := router.Host(host).Subrouter()
	subdomainRouter.PathPrefix(path.Location).HandlerFunc(
		func(w http.ResponseWriter, req *http.Request) {
			req, ok := r.admitClient(w, req)
			if !ok {
				return
			}

			r.logAccess(req)

			if sd.CORS != nil {
				if isCORSPreflight(req) {
					applyCORSHeaders(w, req, sd.CORS)
					w.Header().Add("Vary", "Access-Control-Request-Method")
					w.Header().Add("Vary", "Access-Control-Request-Headers")
					if !allowPreflight(req, sd.CORS) {
						stripCORSHeaders(w.Header())
						w.WriteHeader(http.StatusForbidden)
						return
					}
					w.WriteHeader(http.StatusNoContent)
					return
				}
			}
			if sd.CORS != nil {
				w = &corsResponseWriter{ResponseWriter: w, req: req, cfg: sd.CORS}
			}
			proxy.ServeHTTP(w, req)
		},
	)
}

func applyCORSHeaders(w http.ResponseWriter, req *http.Request, cfg *models.CORSConfig) {
	if cfg == nil {
		return
	}

	// This policy can vary even for absent or rejected origins.
	w.Header().Add("Vary", "Origin")
	allowOrigin, _ := corsAllowedOrigin(requestOrigin(req), cfg.AllowOrigins, cfg.AllowCredentials)
	if allowOrigin == "" {
		return
	}
	w.Header().Set("Access-Control-Allow-Origin", allowOrigin)

	if cfg.AllowCredentials {
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}

	if len(cfg.AllowMethods) > 0 {
		w.Header().Set("Access-Control-Allow-Methods", strings.Join(cfg.AllowMethods, ", "))
	}

	if len(cfg.AllowHeaders) > 0 {
		w.Header().Set("Access-Control-Allow-Headers", strings.Join(cfg.AllowHeaders, ", "))
	}

	if len(cfg.ExposeHeaders) > 0 {
		w.Header().Set("Access-Control-Expose-Headers", strings.Join(cfg.ExposeHeaders, ", "))
	}

	if cfg.MaxAge > 0 {
		w.Header().Set("Access-Control-Max-Age", strconv.Itoa(cfg.MaxAge))
	}
}

func corsAllowedOrigin(origin string, allowOrigins []string, allowCredentials bool) (string, bool) {
	if origin == "" || len(allowOrigins) == 0 {
		return "", false
	}

	// Fail closed if an invalid configuration reaches this boundary.
	if allowCredentials {
		for _, o := range allowOrigins {
			if o == "*" {
				return "", false
			}
		}
	}
	for _, o := range allowOrigins {
		if o == "*" {
			return "*", false
		}
		if o == origin {
			return origin, true
		}
	}

	return "", false
}

func stripCORSHeaders(h http.Header) {
	for name := range h {
		if strings.HasPrefix(strings.ToLower(name), "access-control-") {
			delete(h, name)
		}
	}
}

func requestOrigin(req *http.Request) string {
	values := req.Header.Values("Origin")
	if len(values) != 1 {
		return ""
	}
	origin := values[0]
	if origin == "null" {
		return origin
	}
	if strings.ContainsAny(origin, ", \t\r\n") {
		return ""
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme == "" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(origin, "#") {
		return ""
	}
	return origin
}

func isCORSPreflight(req *http.Request) bool {
	return req.Method == http.MethodOptions && req.Header.Get("Origin") != "" && req.Header.Get("Access-Control-Request-Method") != ""
}

func allowPreflight(req *http.Request, cfg *models.CORSConfig) bool {
	origin, _ := corsAllowedOrigin(requestOrigin(req), cfg.AllowOrigins, cfg.AllowCredentials)
	if origin == "" {
		return false
	}
	methods := req.Header.Values("Access-Control-Request-Method")
	if len(methods) != 1 || !corsTokenAllowed(methods[0], cfg.AllowMethods, false, !cfg.AllowCredentials) {
		return false
	}
	for _, field := range req.Header.Values("Access-Control-Request-Headers") {
		for header := range strings.SplitSeq(field, ",") {
			header = strings.TrimSpace(header)
			if header == "" || !corsTokenAllowed(header, cfg.AllowHeaders, true, !cfg.AllowCredentials && !strings.EqualFold(header, "Authorization")) {
				return false
			}
		}
	}
	return true
}

func corsTokenAllowed(token string, list []string, fold, wildcard bool) bool {
	if !httpguts.ValidHeaderFieldName(token) {
		return false
	}
	for _, entry := range list {
		if entry == "*" {
			if wildcard {
				return true
			}
			continue
		}
		if entry == token || (fold && strings.EqualFold(entry, token)) {
			return true
		}
	}
	return false
}

// Apply policy at final response commitment rather than before proxying:
// ReverseProxy forwards informational headers and clears the header map.
type corsResponseWriter struct {
	http.ResponseWriter
	req   *http.Request
	cfg   *models.CORSConfig
	final bool
}

func (w *corsResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *corsResponseWriter) WriteHeader(status int) {
	if !w.final {
		stripCORSHeaders(w.Header())
		if status >= 200 || status == http.StatusSwitchingProtocols {
			applyCORSHeaders(w.ResponseWriter, w.req, w.cfg)
			w.final = true
		}
	}
	w.ResponseWriter.WriteHeader(status)
}
func (w *corsResponseWriter) Write(p []byte) (int, error) {
	if !w.final {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

// Remove exposed trailer keys after the transport has parsed the body.
type corsTrailerBody struct {
	io.ReadCloser
	trailer func() http.Header
}

func (b *corsTrailerBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		stripCORSHeaders(b.trailer())
	}
	return n, err
}
