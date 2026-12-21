package handlers

import (
	"net/http"

	"github.com/oorrwullie/routy/internal/identity"
)

// admitClient is shared by HTTP and WebSocket paths. No raw forwarding
// header is consulted again after a client passes this boundary.
func (r *Routy) admitClient(w http.ResponseWriter, req *http.Request) (*http.Request, bool) {
	client, err := identity.Resolve(req, r.trustedProxies)
	if err != nil {
		http.Error(w, "Invalid client address", http.StatusBadRequest)
		return nil, false
	}
	if r.denyList.IsDeniedAddr(client.Peer) || (client.Address != client.Peer && r.denyList.IsDeniedAddr(client.Address)) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return nil, false
	}
	return identity.WithClient(req, client), true
}
