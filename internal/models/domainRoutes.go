package models

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/oorrwullie/routy/internal/identity"
	"gopkg.in/yaml.v2"
)

const configFilename string = "cfg.yaml"

type (
	Routes struct {
		TrustedProxies []string   `yaml:"trustedProxies,omitempty"`
		Domains        []Domain   `yaml:"domains"`
		TLSRoutes      []TLSRoute `yaml:"tlsRoutes,omitempty"`
	}

	Domain struct {
		Name       string      `yaml:"name"`
		Subdomains []Subdomain `yaml:"subdomains"`
		Paths      []Path      `yaml:"paths"`
	}

	Subdomain struct {
		Name  string      `yaml:"name"`
		CORS  *CORSConfig `yaml:"cors,omitempty"`
		Paths []Path      `yaml:"paths"`
	}

	CORSConfig struct {
		AllowOrigins     []string `yaml:"allowOrigins,omitempty"`
		AllowMethods     []string `yaml:"allowMethods,omitempty"`
		AllowHeaders     []string `yaml:"allowHeaders,omitempty"`
		ExposeHeaders    []string `yaml:"exposeHeaders,omitempty"`
		AllowCredentials bool     `yaml:"allowCredentials,omitempty"`
		MaxAge           int      `yaml:"maxAge,omitempty"`
	}

	Path struct {
		Location         string `yaml:"location"`
		Upgrade          bool   `yaml:"upgrade"`
		Target           string `yaml:"target"`
		ListenPort       int    `yaml:"listenPort,omitempty"`
		UpstreamProtocol string `yaml:"upstreamProtocol,omitempty"`
	}

	// TLSRoute is a raw TLS passthrough route. Routy reads the SNI from the
	// ClientHello and proxies the encrypted TCP stream to Target without
	// terminating TLS.
	TLSRoute struct {
		Host   string `yaml:"host"`
		Target string `yaml:"target"`
	}
)

func GetDomainRoutes() (*Routes, error) {
	data := &Routes{}

	m, err := NewModel()
	if err != nil {
		return nil, err
	}

	res, err := m.getFileData(configFilename)
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(res))
	dec.SetStrict(true)
	if err = dec.Decode(data); err != nil {
		return nil, fmt.Errorf("invalid route configuration: %w", err)
	}
	var extra any
	if err = dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("configuration must contain exactly one YAML document")
	}

	if _, err := identity.ParseTrustedProxies(data.TrustedProxies); err != nil {
		return nil, err
	}
	for _, domain := range data.Domains {
		for _, subdomain := range domain.Subdomains {
			if cfg := subdomain.CORS; cfg != nil && cfg.AllowCredentials {
				for _, origin := range cfg.AllowOrigins {
					if origin == "*" {
						return nil, fmt.Errorf("CORS for %s.%s: wildcard origins cannot be used with credentials", subdomain.Name, domain.Name)
					}
				}
			}
		}
	}
	if err := data.validateRoutes(); err != nil {
		return nil, err
	}
	return data, nil
}
