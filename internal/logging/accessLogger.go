package logging

import (
	"net/http"
	"strings"
	"time"

	"github.com/oorrwullie/routy/internal/identity"
)

// AccessLogEntry holds only bounded, immutable values, not the live request.
type AccessLogEntry struct {
	Timestamp string
	IPAddress string
	Host      string
	Method    string
	URL       string
	UserAgent string `json:"User-Agent"`
}

func NewAccessLogEntry(req *http.Request) AccessLogEntry {
	path := ""
	if req.URL != nil {
		path = req.URL.EscapedPath()
	}
	return AccessLogEntry{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		IPAddress: GetRequestRemoteAddress(req),
		Host:      boundedString(req.Host, 256),
		Method:    boundedString(req.Method, 32),
		URL:       boundedString(path, 2048),
		UserAgent: boundedString(req.UserAgent(), 1024),
	}
}

func boundedString(value string, limit int) string {
	if len(value) > limit {
		value = value[:limit]
	}
	return strings.Clone(value)
}

func StartAccessLogger(requestChan <-chan AccessLogEntry) error {
	return writeRecords("access.log", requestChan)
}

func GetRequestRemoteAddress(r *http.Request) string {
	if client, ok := identity.FromRequest(r); ok {
		return client.Address.String()
	}
	return ipAddrFromRemoteAddr(r.RemoteAddr)
}

func ipAddrFromRemoteAddr(s string) string {
	addr, err := identity.Peer(s)
	if err != nil {
		return ""
	}
	return addr.String()
}
