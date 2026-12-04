package enroll

import (
	"errors"
	"net/http"
	"strings"
	"time"
)

// AdminPathPrefix is served on the daemon's loopback IPC endpoint (already
// bearer-token authenticated) for `pnet enroll ...` commands.
const AdminPathPrefix = "/v1/enroll-admin/"

type AdminApproveRequest struct {
	Ref    string   `json:"ref"`
	Groups []string `json:"groups,omitempty"`
	Force  bool     `json:"force,omitempty"`
}

type AdminRejectRequest struct {
	Ref    string `json:"ref"`
	Reason string `json:"reason,omitempty"`
}

type AdminRevokeRequest struct {
	PeerName string `json:"peername"`
}

type AdminSetGroupsRequest struct {
	PeerName string   `json:"peername"`
	Groups   []string `json:"groups"`
}

type AdminRenamePeerRequest struct {
	PeerName    string `json:"peername"`
	NewPeerName string `json:"new_peername"`
}

type AdminAuthKeyRequest struct {
	Groups      []string `json:"groups,omitempty"`
	Reusable    bool     `json:"reusable,omitempty"`
	TTL         string   `json:"ttl"`
	Description string   `json:"description,omitempty"`
}

type AdminAuthKeyResponse struct {
	Key   string  `json:"key"`
	Token string  `json:"token"`
	Info  AuthKey `json:"info"`
}

type AdminDeleteAuthKeyRequest struct {
	ID string `json:"id"`
}

type AdminTokenResponse struct {
	Token string `json:"token"`
}

// AdminHandler serves admin operations under AdminPathPrefix.
func (s *Server) AdminHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op := strings.TrimPrefix(r.URL.Path, AdminPathPrefix)
		switch {
		case r.Method == http.MethodGet && op == "pending":
			writeJSON(w, http.StatusOK, s.Pending())
		case r.Method == http.MethodGet && op == "nodes":
			writeJSON(w, http.StatusOK, s.Nodes())
		case r.Method == http.MethodGet && op == "authkeys":
			writeJSON(w, http.StatusOK, s.AuthKeys())
		case r.Method == http.MethodGet && op == "token":
			writeJSON(w, http.StatusOK, AdminTokenResponse{Token: s.JoinToken("")})
		case r.Method == http.MethodPost && op == "approve":
			var req AdminApproveRequest
			if !decodeAdmin(w, r, &req) {
				return
			}
			record, err := s.Approve(req.Ref, req.Groups, req.Force)
			respondAdmin(w, record, err)
		case r.Method == http.MethodPost && op == "reject":
			var req AdminRejectRequest
			if !decodeAdmin(w, r, &req) {
				return
			}
			respondAdmin(w, map[string]string{"status": "rejected"}, s.Reject(req.Ref, req.Reason))
		case r.Method == http.MethodPost && op == "revoke":
			var req AdminRevokeRequest
			if !decodeAdmin(w, r, &req) {
				return
			}
			record, err := s.Revoke(req.PeerName)
			respondAdmin(w, record, err)
		case r.Method == http.MethodPost && op == "set-groups":
			var req AdminSetGroupsRequest
			if !decodeAdmin(w, r, &req) {
				return
			}
			record, err := s.UpdateGroups(req.PeerName, req.Groups)
			respondAdmin(w, record, err)
		case r.Method == http.MethodPost && op == "rename-peer":
			var req AdminRenamePeerRequest
			if !decodeAdmin(w, r, &req) {
				return
			}
			record, err := s.RenamePeer(req.PeerName, req.NewPeerName)
			respondAdmin(w, record, err)
		case r.Method == http.MethodPost && op == "authkey-create":
			var req AdminAuthKeyRequest
			if !decodeAdmin(w, r, &req) {
				return
			}
			ttl, err := time.ParseDuration(req.TTL)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid ttl: "+err.Error())
				return
			}
			plain, info, err := s.CreateAuthKey(req.Groups, req.Reusable, ttl, req.Description)
			respondAdmin(w, AdminAuthKeyResponse{Key: plain, Token: s.JoinToken(plain), Info: info}, err)
		case r.Method == http.MethodPost && op == "authkey-delete":
			var req AdminDeleteAuthKeyRequest
			if !decodeAdmin(w, r, &req) {
				return
			}
			respondAdmin(w, map[string]string{"status": "deleted"}, s.DeleteAuthKey(req.ID))
		default:
			writeError(w, http.StatusNotFound, "unknown enroll admin operation")
		}
	})
}

func decodeAdmin(w http.ResponseWriter, r *http.Request, out any) bool {
	if err := decodeBody(w, r, out); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return false
	}
	return true
}

func respondAdmin(w http.ResponseWriter, v any, err error) {
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, v)
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrConflict):
		writeError(w, http.StatusConflict, err.Error())
	default:
		writeError(w, http.StatusBadRequest, err.Error())
	}
}
