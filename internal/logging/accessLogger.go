package logging

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/oorrwullie/routy/internal/identity"
	"github.com/oorrwullie/routy/internal/models"
)

func StartAccessLogger(requestChan <-chan *http.Request) error {
	m, err := models.NewModel()
	if err != nil {
		return err
	}

	for request := range requestChan {
		entry, err := json.Marshal(struct {
			Timestamp string
			IPAddress string
			URL       string
			UserAgent string `json:"User-Agent"`
		}{
			Timestamp: time.Now().Format("15:04:05 MST 10-02-2006"),
			IPAddress: GetRequestRemoteAddress(request),
			URL:       request.URL.String(),
			UserAgent: request.Header.Get("User-Agent"),
		})
		if err != nil {
			continue
		}

		if err := m.WriteToAccessLog(string(entry) + "\n"); err != nil {
			continue
		}
	}

	return nil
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
