package models

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGetDomainRoutes(t *testing.T) {
	tests := []struct {
		name      string
		writeCfg  bool
		cfg       string
		wantNames []string
		wantErr   bool
	}{
		{
			name:      "missing config returns error",
			wantErr:   true,
			writeCfg:  false,
			wantNames: nil,
		},
		{
			name:     "valid config parses",
			writeCfg: true,
			cfg: `domains:
  - name: example.com
    paths:
      - location: /
        target: http://127.0.0.1:8080
        upgrade: false
    subdomains:
      - name: api
        paths:
          - location: /v1
            target: http://127.0.0.2:8080
            upgrade: false
`,
			wantNames: []string{"example.com"},
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			tmp := t.TempDir()
			cfgDir := filepath.Join(tmp, "routy")
			t.Setenv("ROUTY_DATA_DIR", cfgDir)
			if err := os.MkdirAll(cfgDir, 0750); err != nil {
				t.Fatalf("mkdir: %v", err)
			}

			if tt.writeCfg {
				if err := os.WriteFile(filepath.Join(cfgDir, configFilename), []byte(tt.cfg), 0600); err != nil {
					t.Fatalf("write cfg: %v", err)
				}
			}

			routes, err := GetDomainRoutes()
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if len(routes.Domains) != len(tt.wantNames) {
				t.Fatalf("domain count = %d, want %d", len(routes.Domains), len(tt.wantNames))
			}
			for i, name := range tt.wantNames {
				if routes.Domains[i].Name != name {
					t.Fatalf("domain[%d] = %q, want %q", i, routes.Domains[i].Name, name)
				}
			}
		})
	}
}

func TestTrustedProxyConfigValidation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ROUTY_DATA_DIR", dir)
	file := filepath.Join(dir, configFilename)
	for _, tc := range []struct {
		cfg   string
		valid bool
	}{
		{"trustedProxies: ['192.0.2.1/32','2001:db8::/64']", true},
		{"trustedProxies: ['0.0.0.0/0']", false},
		{"trustedProxies: ['bad']", false},
	} {
		if err := os.WriteFile(file, []byte(tc.cfg+"\ndomains: [{name: example.test, paths: [{location: /, target: http://127.0.0.1:8080}]}]"), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := GetDomainRoutes()
		if (err == nil) != tc.valid {
			t.Fatalf("config %q unexpected result %v", tc.cfg, err)
		}
	}
}

func TestRejectWildcardCredentialedCORS(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ROUTY_DATA_DIR", dir)
	cfg := "domains:\n  - name: example.test\n    subdomains:\n      - name: api\n        cors:\n          allowOrigins: ['*', 'https://allowed.example']\n          allowCredentials: true\n        paths: [{location: /, target: http://127.0.0.1:8080}]\n"
	if err := os.WriteFile(filepath.Join(dir, configFilename), []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := GetDomainRoutes(); err == nil {
		t.Fatal("invalid CORS policy accepted")
	}
}

func TestStrictRouteConfiguration(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ROUTY_DATA_DIR", dir)
	path := filepath.Join(dir, configFilename)
	for _, tc := range []struct {
		name, cfg string
		valid     bool
	}{
		{"default port", "domains: [{name: Example.COM, paths: [{location: /, target: http://backend.example}]}]", true},
		{"specific before catchall", "domains: [{name: example.com, paths: [{location: /api, target: http://backend.example:80}, {location: /, target: 'https://[2001:db8::1]:443'}]}]", true},
		{"tls only", "tlsRoutes: [{host: MQTT.example.com, target: 'tls://[2001:db8::1]'}]", true},
		{"ws", "domains: [{name: example.com, paths: [{location: /ws, target: ws://localhost:1234, upgrade: true, listenPort: 9000}]}]", true},
		{"unknown field", "domains: [{name: example.com, paths: [{location: /, targte: http://localhost}]}]", false},
		{"duplicate yaml key", "domains: [{name: example.com, name: another.com, paths: [{location: /, target: http://backend.example}]}]", false},
		{"multiple docs", "domains: [{name: example.com, paths: [{location: /, target: http://backend.example}]}]\n---\ndomains: []", false},
		{"empty", "domains: []", false},
		{"relative target", "domains: [{name: example.com, paths: [{location: /, target: localhost}]}]", false},
		{"wrong scheme", "domains: [{name: example.com, paths: [{location: /, target: ftp://localhost}]}]", false},
		{"bad port", "domains: [{name: example.com, paths: [{location: /, target: http://backend.example:65536}]}]", false},
		{"empty port", "domains: [{name: example.com, paths: [{location: /, target: 'http://localhost:'}]}]", false},
		{"duplicate host", "domains: [{name: example.com, paths: [{location: /, target: http://backend.example}]}, {name: EXAMPLE.com, paths: [{location: /, target: http://backend.example}]}]", false},
		{"overlap", "domains: [{name: example.com, paths: [{location: /, target: http://backend.example}]}]\ntlsRoutes: [{host: EXAMPLE.com, target: localhost}]", false},
		{"shadowed", "domains: [{name: example.com, paths: [{location: /, target: http://backend.example}, {location: /api, target: http://backend.example}]}]", false},
		{"duplicate prefix", "domains: [{name: example.com, paths: [{location: /api, target: http://backend.example}, {location: /api, target: http://backend.example}]}]", false},
		{"unclean path", "domains: [{name: example.com, paths: [{location: /a//b, target: http://backend.example}]}]", false},
		{"path pattern", "domains: [{name: example.com, paths: [{location: '/{id}', target: http://backend.example}]}]", false},
		{"invalid hostname", "domains: [{name: '-example.com', paths: [{location: /, target: http://backend.example}]}]", false},
		{"bad tls target", "tlsRoutes: [{host: example.com, target: 'tcp://localhost:0'}]", false},
		{"duplicate tls", "tlsRoutes: [{host: example.com, target: localhost}, {host: EXAMPLE.com, target: localhost}]", false},
		{"wrong ws scheme", "domains: [{name: example.com, paths: [{location: /ws, target: http://backend.example, upgrade: true, listenPort: 9000}]}]", false},
		{"reserved ws port", "domains: [{name: example.com, paths: [{location: /ws, target: ws://localhost, upgrade: true, listenPort: 443}]}]", false},
		{"local HTTP loop", "domains: [{name: example.com, paths: [{location: /, target: http://localhost}]}]", false},
		{"local WS loop", "domains: [{name: example.com, paths: [{location: /ws, target: ws://localhost:9000, upgrade: true, listenPort: 9000}]}]", false},
		{"local TLS loop", "tlsRoutes: [{host: example.com, target: localhost}]", false},
		{"multiple ws routes", "domains: [{name: example.com, paths: [{location: /ws, target: ws://localhost:1234, upgrade: true, listenPort: 9000}]}, {name: another.com, paths: [{location: /other, target: ws://localhost:1235, upgrade: true, listenPort: 9001}]}]", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tc.cfg), 0600); err != nil {
				t.Fatal(err)
			}
			r, err := GetDomainRoutes()
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%t got %v", tc.valid, err)
			}
			if tc.name == "tls only" && (r.TLSRoutes[0].Host != "mqtt.example.com" || r.TLSRoutes[0].Target != "[2001:db8::1]:443") {
				t.Fatalf("incorrect normalized route: %+v", r.TLSRoutes[0])
			}
		})
	}
	sample, err := os.ReadFile("../../cfg.yaml.dist")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, sample, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = GetDomainRoutes(); err != nil {
		t.Fatalf("sample config invalid: %v", err)
	}
}

func TestUpstreamProtocolValidation(t *testing.T) {
	for _, tc := range []struct {
		p     Path
		valid bool
	}{
		{Path{Target: "https://backend.example", UpstreamProtocol: "auto"}, true},
		{Path{Target: "http://backend.example", UpstreamProtocol: "http1"}, true},
		{Path{Target: "https://backend.example", UpstreamProtocol: "h2"}, true},
		{Path{Target: "http://backend.example", UpstreamProtocol: "h2"}, false},
		{Path{Target: "http://192.168.0.2:8080", UpstreamProtocol: "h2c"}, true},
		{Path{Target: "http://[fd00::1]:8080", UpstreamProtocol: "h2c"}, true},
		{Path{Target: "http://127.0.0.1:8080", UpstreamProtocol: "h2c"}, true},
		{Path{Target: "http://203.0.113.2:8080", UpstreamProtocol: "h2c"}, false},
		{Path{Target: "http://backend.example", UpstreamProtocol: "h2c"}, false},
		{Path{Target: "https://192.168.0.2", UpstreamProtocol: "h2c"}, false},
		{Path{Target: "ws://localhost:9000", Upgrade: true, UpstreamProtocol: "http1"}, false},
		{Path{Target: "http://backend.example", UpstreamProtocol: "http3"}, false},
	} {
		if err := validateUpstreamProtocol(tc.p); (err == nil) != tc.valid {
			t.Fatalf("%+v valid=%t: %v", tc.p, tc.valid, err)
		}
	}
}
