package models

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
)

func (r *Routes) validateRoutes() error {
	domains := map[string]bool{}
	hosts := map[string]bool{}
	wsPort := 0
	register := func(host string, paths []Path) error {
		if hosts[host] {
			return fmt.Errorf("duplicate route host %q", host)
		}
		hosts[host] = true
		if len(paths) == 0 {
			return fmt.Errorf("host %q has no paths", host)
		}
		var prefixes []string
		for _, p := range paths {
			if !validLocation(p.Location) {
				return fmt.Errorf("invalid literal path prefix for %q: %q", host, p.Location)
			}
			if err := validateURLTarget(p.Target, p.Upgrade); err != nil {
				return fmt.Errorf("invalid target for %q %q: %w", host, p.Location, err)
			}
			if err := validateUpstreamProtocol(p); err != nil {
				return fmt.Errorf("route %q %q: %w", host, p.Location, err)
			}
			if p.Upgrade {
				if p.ListenPort < 1 || p.ListenPort > 65535 || p.ListenPort == 80 || p.ListenPort == 443 {
					return fmt.Errorf("invalid WebSocket listen port for %q", host)
				}
				// The legacy WebSocket implementation uses a shared mux and one server per path.
				if wsPort != 0 {
					return fmt.Errorf("only one WebSocket route is supported until dedicated listener isolation: %q %q", host, p.Location)
				}
				wsPort = p.ListenPort
			} else {
				if p.ListenPort != 0 {
					return fmt.Errorf("listenPort requires a WebSocket route for %q", host)
				}
				for _, prefix := range prefixes {
					if strings.HasPrefix(p.Location, prefix) {
						return fmt.Errorf("path %q on %q is shadowed by earlier prefix %q", p.Location, host, prefix)
					}
				}
				prefixes = append(prefixes, p.Location)
			}
		}
		return nil
	}
	for i := range r.Domains {
		domain := &r.Domains[i]
		domain.Name = strings.ToLower(domain.Name)
		if !validDNSName(domain.Name) || domains[domain.Name] {
			return fmt.Errorf("invalid or duplicate domain %q", domain.Name)
		}
		domains[domain.Name] = true
		if len(domain.Paths) == 0 && len(domain.Subdomains) == 0 {
			return fmt.Errorf("domain %q has no routes", domain.Name)
		}
		if len(domain.Paths) > 0 {
			if err := register(domain.Name, domain.Paths); err != nil {
				return err
			}
		}
		for j := range domain.Subdomains {
			sub := &domain.Subdomains[j]
			sub.Name = strings.ToLower(sub.Name)
			host := sub.Name + "." + domain.Name
			if !validDNSName(sub.Name) || !validDNSName(host) || sub.Name == domain.Name {
				return fmt.Errorf("invalid subdomain %q for %q", sub.Name, domain.Name)
			}
			if err := register(host, sub.Paths); err != nil {
				return err
			}
		}
	}
	for i := range r.TLSRoutes {
		route := &r.TLSRoutes[i]
		route.Host = strings.ToLower(route.Host)
		if !validDNSName(route.Host) || hosts[route.Host] {
			return fmt.Errorf("invalid, duplicate or conflicting TLS hostname %q", route.Host)
		}
		target, err := validatedTCPAddress(route.Target)
		if err != nil {
			return fmt.Errorf("invalid TLS target for %q: %w", route.Host, err)
		}
		route.Target = target
		hosts[route.Host] = true
	}
	if len(hosts) == 0 {
		return fmt.Errorf("configuration has no routes")
	}
	// Reject unambiguous local loops into Routy's reserved listeners, including
	// the legacy WebSocket listener if present. Do not resolve DNS at startup.
	for _, domain := range r.Domains {
		lists := [][]Path{domain.Paths}
		for _, sub := range domain.Subdomains {
			lists = append(lists, sub.Paths)
		}
		for _, paths := range lists {
			for _, p := range paths {
				u, _ := url.Parse(p.Target) // already validated
				port := u.Port()
				if port == "" {
					if u.Scheme == "https" || u.Scheme == "wss" {
						port = "443"
					} else {
						port = "80"
					}
				}
				n, _ := strconv.Atoi(port)
				if localListenerTarget(u.Hostname(), n, wsPort) {
					return fmt.Errorf("target for %q %q loops into Routy's listener", domain.Name, p.Location)
				}
			}
		}
	}
	for _, route := range r.TLSRoutes {
		host, port, _ := net.SplitHostPort(route.Target)
		n, _ := strconv.Atoi(port)
		if localListenerTarget(host, n, wsPort) {
			return fmt.Errorf("TLS target for %q loops into Routy's listener", route.Host)
		}
	}
	return nil
}

func validLocation(location string) bool {
	if !strings.HasPrefix(location, "/") || strings.ContainsAny(location, "{}?#%\\") {
		return false
	}
	for _, c := range location {
		if c <= 32 || c == 127 {
			return false
		}
	}
	clean := path.Clean(location)
	return location == clean || (clean != "/" && location == clean+"/")
}

func validDNSName(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' {
				continue
			}
			return false
		}
	}
	return true
}
func validBackendHost(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	return validDNSName(strings.TrimSuffix(host, "."))
}
func validPort(port string) bool {
	if port == "" {
		return false
	}
	for _, c := range port {
		if c < '0' || c > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	return err == nil && n > 0 && n <= 65535
}

func validateURLTarget(raw string, upgrade bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") || !validBackendHost(u.Hostname()) {
		return fmt.Errorf("expected an absolute URL with a valid host and no userinfo or fragment")
	}
	if (!upgrade && u.Scheme != "http" && u.Scheme != "https") || (upgrade && u.Scheme != "ws" && u.Scheme != "wss") {
		return fmt.Errorf("unexpected target scheme %q", u.Scheme)
	}
	if strings.HasSuffix(u.Host, ":") || (u.Port() != "" && !validPort(u.Port())) {
		return fmt.Errorf("invalid target port")
	}
	// Bare IPv6 is not a valid URL authority; brackets are required.
	if strings.Count(u.Host, ":") > 1 && !strings.HasPrefix(u.Host, "[") {
		return fmt.Errorf("IPv6 URL targets require brackets")
	}
	if strings.HasPrefix(u.Host, "[") {
		addr, err := netip.ParseAddr(u.Hostname())
		if err != nil || !addr.Is6() {
			return fmt.Errorf("brackets require IPv6 address")
		}
	}
	return nil
}

func validatedTCPAddress(raw string) (string, error) {
	address := raw
	if strings.HasPrefix(address, "tls://") {
		address = strings.TrimPrefix(address, "tls://")
	} else if strings.HasPrefix(address, "tcp://") {
		address = strings.TrimPrefix(address, "tcp://")
	}
	if strings.TrimSpace(address) != address || address == "" {
		return "", fmt.Errorf("expected a TCP host or host:port")
	}
	if host, port, err := net.SplitHostPort(address); err == nil {
		if strings.HasPrefix(address, "[") {
			addr, err := netip.ParseAddr(host)
			if err != nil || !addr.Is6() {
				return "", fmt.Errorf("brackets require IPv6 address")
			}
		}
		if !validBackendHost(host) || !validPort(port) {
			return "", fmt.Errorf("invalid TCP host or port")
		}
		return net.JoinHostPort(host, port), nil
	}
	if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
		address = address[1 : len(address)-1]
		addr, err := netip.ParseAddr(address)
		if err != nil || !addr.Is6() {
			return "", fmt.Errorf("brackets require IPv6 address")
		}
	}
	if !validBackendHost(address) {
		return "", fmt.Errorf("invalid TCP host")
	}
	return net.JoinHostPort(address, "443"), nil
}

func localListenerTarget(host string, port, wsPort int) bool {
	if port != 80 && port != 443 && (wsPort == 0 || port != wsPort) {
		return false
	}
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		return addr.IsLoopback() || addr.IsUnspecified()
	}
	return false
}

func validateUpstreamProtocol(p Path) error {
	if p.UpstreamProtocol == "" {
		return nil
	}
	if p.Upgrade {
		return fmt.Errorf("upstreamProtocol is only for HTTP routes")
	}
	u, _ := url.Parse(p.Target) // already validated
	switch p.UpstreamProtocol {
	case "auto", "http1":
		return nil
	case "h2":
		if u.Scheme != "https" {
			return fmt.Errorf("h2 requires an https target")
		}
	case "h2c":
		addr, err := netip.ParseAddr(u.Hostname())
		if err != nil {
			return fmt.Errorf("h2c requires a trusted private or loopback IP literal")
		}
		addr = addr.Unmap()
		if u.Scheme != "http" || (!addr.IsPrivate() && !addr.IsLoopback()) {
			return fmt.Errorf("h2c requires an http target with a private or loopback IP literal")
		}
	default:
		return fmt.Errorf("unknown upstreamProtocol %q", p.UpstreamProtocol)
	}
	return nil
}
