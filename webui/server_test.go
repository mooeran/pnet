package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"pnet/config"
	"pnet/enroll"

	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

type mockBackend struct {
	mu              sync.Mutex
	store           *ConfigStore
	enrollEnabled   bool
	nodes           []NodeItem
	pending         []enroll.PendingView
	authKeys        []enroll.AuthKey
	revoked         []enroll.RevokedEntry
	crlNum          int64
	pushedNodes     []string
	aclChanged      int
	pingRTT         time.Duration
	pingErr         error
	connectionsErr  error
	updateGroupsErr error
}

func newMockBackend(t *testing.T) *mockBackend {
	t.Helper()
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "node-configs")
	if err := os.MkdirAll(filepath.Join(cfgDir, "_groups"), 0o700); err != nil {
		t.Fatal(err)
	}
	ctrlPath := filepath.Join(dir, "center.yml")
	ctrlYAML := `# control node config
p2p:
  ca_files: [/etc/pnet/root.crt]
  node_cert_file: /etc/pnet/center.crt
  node_key_file: /etc/pnet/center.key
  obfs_key: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
  config_dir: /etc/pnet/node-configs
web_ui:
  enabled: true
  listen: 127.0.0.1:8090
  password_hash: "$2a$10$abcdef1234567890abcdef1234567890abcdef1234567890abcde"
  token: "super-secret-static-token-123456"
httptun:
  enabled: true
  server:
    enabled: true
    auth_token: "httptun-server-secret"
  clients:
    - name: c1
      auth_token: "httptun-client-secret-1"
ssh_service:
  enabled: true
  users:
    - user: admin
      password: "$2a$10$sshpasswordhashvalue000000000000000000000000000000000"
`
	if err := os.WriteFile(ctrlPath, []byte(ctrlYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	b := &mockBackend{
		enrollEnabled: true,
		crlNum:        4,
		pingRTT:       12500 * time.Microsecond,
		nodes: []NodeItem{
			{PeerName: "center", PeerID: "12D3KooWCenter", Status: "online", IsLocal: true, Groups: []string{"ops"}},
			{PeerName: "web-01", PeerID: "12D3KooWWeb01", Status: "online", Groups: []string{"ops"}, Enrolled: true},
			{PeerName: "web-02", PeerID: "12D3KooWWeb02", Status: "offline", Groups: []string{"ops", "db"}, Enrolled: true},
			{PeerName: "old-01", PeerID: "12D3KooWOld01", Status: "revoked", Groups: []string{"ops"}, Enrolled: true},
		},
		pending: []enroll.PendingView{
			{ID: "req-1", Code: "7F3K-Q9WD", PeerName: "web-03", PeerID: "12D3KooWWeb03", CreatedAt: time.Now()},
		},
		authKeys: []enroll.AuthKey{
			{ID: "ak01", Groups: []string{"ops"}, Reusable: true, ExpiresAt: time.Now().Add(time.Hour)},
		},
		revoked: []enroll.RevokedEntry{
			{Serial: "1001", PeerName: "old-01", RevokedAt: time.Now(), NotAfter: time.Now().Add(24 * time.Hour)},
		},
	}
	b.store = &ConfigStore{
		ConfigDir:         cfgDir,
		ControlConfigPath: ctrlPath,
		HasConfigAdmin:    true,
		OnNodeChanged: func(_ context.Context, peerName string) error {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.pushedNodes = append(b.pushedNodes, peerName)
			return nil
		},
		OnACLChanged: func(_ context.Context) error {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.aclChanged++
			return nil
		},
	}
	return b
}

func (b *mockBackend) Overview() OverviewResponse {
	b.mu.Lock()
	defer b.mu.Unlock()
	return OverviewResponse{
		PeerName:  "center",
		PeerID:    "12D3KooWCenter",
		Groups:    []string{"ops"},
		Roles:     []string{"config-admin"},
		CRLNumber: b.crlNum,
		Capabilities: Capabilities{
			HasEnroll:      b.enrollEnabled,
			HasConfigAdmin: b.store.HasConfigAdmin,
			HasConfigDir:   b.store.ConfigDir != "",
		},
	}
}

func (b *mockBackend) Nodes() []NodeItem {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]NodeItem, len(b.nodes))
	copy(out, b.nodes)
	return out
}

func (b *mockBackend) NodeConnections(_ context.Context, name string) (NodeConnectionsResponse, error) {
	return NodeConnectionsResponse{
		PeerName: name, PeerID: "source-id", CollectedAt: time.Now(),
		Connections: []PeerConnection{{
			PeerName: "web-02", PeerID: "dest-id", Streams: 2,
			NodeConn: NodeConn{RemoteAddr: "/ip4/192.0.2.1/tcp/4001", Direction: "Inbound"},
		}},
	}, b.connectionsErr
}

func (b *mockBackend) PingNode(_ context.Context, _ string) (time.Duration, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pingRTT, b.pingErr
}

func (b *mockBackend) RenameNodePeer(old, new string) (*enroll.NodeRecord, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.enrollEnabled {
		return nil, ErrDisabled
	}
	var rec *enroll.NodeRecord
	for i := range b.nodes {
		if b.nodes[i].PeerName == old {
			if !b.nodes[i].Enrolled {
				return nil, enroll.ErrNotFound
			}
			if b.nodes[i].Status == "revoked" {
				return nil, enroll.ErrConflict
			}
			for _, other := range b.nodes {
				if other.PeerName == new {
					return nil, enroll.ErrConflict
				}
			}
			b.nodes[i].PeerName = new
			rec = &enroll.NodeRecord{PeerName: new, Groups: append([]string(nil), b.nodes[i].Groups...), Status: enroll.NodeActive}
			if b.store != nil && strings.TrimSpace(b.store.ConfigDir) != "" {
				oldPath := filepath.Join(b.store.ConfigDir, old+".yml")
				newPath := filepath.Join(b.store.ConfigDir, new+".yml")
				if _, err := os.Stat(oldPath); err == nil {
					_ = os.Rename(oldPath, newPath)
				}
			}
			break
		}
	}
	if rec == nil {
		return nil, enroll.ErrNotFound
	}
	return rec, nil
}

func (b *mockBackend) UpdateNodeGroups(peerName string, groups []string) (*enroll.NodeRecord, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.updateGroupsErr != nil {
		return nil, b.updateGroupsErr
	}
	if !b.enrollEnabled {
		return nil, ErrDisabled
	}
	if len(groups) == 0 {
		return nil, enroll.ErrInvalid
	}
	for i := range b.nodes {
		if b.nodes[i].PeerName == peerName {
			if !b.nodes[i].Enrolled {
				return nil, enroll.ErrNotFound
			}
			if b.nodes[i].Status == "revoked" {
				return nil, enroll.ErrConflict
			}
			b.nodes[i].Groups = append([]string(nil), groups...)
			b.nodes[i].PendingRenew = true
			b.crlNum++
			return &enroll.NodeRecord{
				PeerName: peerName,
				PeerID:   b.nodes[i].PeerID,
				Groups:   append([]string(nil), groups...),
				Status:   enroll.NodeActive,
			}, nil
		}
	}
	return nil, enroll.ErrNotFound
}

func (b *mockBackend) SetNodeDisplayName(peerName, displayName string) (string, error) {
	cleanPeer, err := ValidatePeerPathName(peerName)
	if err != nil {
		return "", err
	}
	cleanName, err := NormalizeDisplayName(displayName)
	if err != nil {
		return "", err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := range b.nodes {
		if b.nodes[i].PeerName == cleanPeer {
			b.nodes[i].DisplayName = cleanName
			return cleanName, nil
		}
	}
	return "", ErrNotFound
}

func (b *mockBackend) EnrollState() EnrollStateResponse {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.enrollEnabled {
		return EnrollStateResponse{Enabled: false}
	}
	return EnrollStateResponse{
		Enabled:       true,
		Pending:       append([]enroll.PendingView(nil), b.pending...),
		AuthKeys:      append([]enroll.AuthKey(nil), b.authKeys...),
		Revoked:       append([]enroll.RevokedEntry(nil), b.revoked...),
		CRLNumber:     b.crlNum,
		JoinToken:     "pnetjoin://ctl.example.com:443?ca=sha256:abc&peer=center&tls=1",
		PublicAddr:    "ctl.example.com:443",
		PublicTLS:     true,
		DefaultGroups: []string{"ops"},
	}
}

func (b *mockBackend) ApproveEnroll(ref string, groups []string, _ bool) (*enroll.NodeRecord, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.enrollEnabled {
		return nil, ErrDisabled
	}
	for i, p := range b.pending {
		if p.ID == ref || p.Code == ref {
			b.pending = append(b.pending[:i], b.pending[i+1:]...)
			if len(groups) == 0 {
				groups = []string{"ops"}
			}
			return &enroll.NodeRecord{PeerName: p.PeerName, PeerID: p.PeerID, Groups: groups, Status: enroll.NodeActive}, nil
		}
	}
	return nil, enroll.ErrNotFound
}

func (b *mockBackend) RejectEnroll(ref, _ string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.enrollEnabled {
		return ErrDisabled
	}
	for i, p := range b.pending {
		if p.ID == ref || p.Code == ref {
			b.pending = append(b.pending[:i], b.pending[i+1:]...)
			return nil
		}
	}
	return enroll.ErrNotFound
}

func (b *mockBackend) RevokeNode(peerName string) (*enroll.NodeRecord, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.enrollEnabled {
		return nil, ErrDisabled
	}
	for i := range b.nodes {
		if b.nodes[i].PeerName == peerName {
			b.nodes[i].Status = "revoked"
			b.crlNum++
			return &enroll.NodeRecord{PeerName: peerName, Status: enroll.NodeRevoked}, nil
		}
	}
	return nil, enroll.ErrNotFound
}

func (b *mockBackend) CreateAuthKey(groups []string, reusable bool, ttl time.Duration, desc string) (AuthKeyCreateResponse, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.enrollEnabled {
		return AuthKeyCreateResponse{}, ErrDisabled
	}
	k := enroll.AuthKey{
		ID:          "ak-new",
		Groups:      groups,
		Reusable:    reusable,
		Description: desc,
		CreatedAt:   time.Now(),
		ExpiresAt:   time.Now().Add(ttl),
	}
	b.authKeys = append(b.authKeys, k)
	return AuthKeyCreateResponse{Key: "pnetkey-plain", Token: "pnetjoin://ctl?key=pnetkey-plain", Info: k}, nil
}

func (b *mockBackend) DeleteAuthKey(id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.enrollEnabled {
		return ErrDisabled
	}
	for i, k := range b.authKeys {
		if k.ID == id {
			b.authKeys = append(b.authKeys[:i], b.authKeys[i+1:]...)
			return nil
		}
	}
	return enroll.ErrNotFound
}

func (b *mockBackend) ListConfigs() (ConfigListResponse, error) { return b.store.List() }
func (b *mockBackend) ReadConfig(scope, name string) (ConfigFileResponse, error) {
	return b.store.Read(scope, name)
}
func (b *mockBackend) WriteConfig(ctx context.Context, scope, name, content string) (ConfigWriteResponse, error) {
	return b.store.Write(ctx, scope, name, content)
}
func (b *mockBackend) DeleteConfig(ctx context.Context, scope, name string) error {
	return b.store.Delete(ctx, scope, name)
}
func (b *mockBackend) ApplyGroupConfig(ctx context.Context, groupName string, dryRun bool) (ApplyGroupResponse, error) {
	b.mu.Lock()
	var targets []string
	for _, n := range b.nodes {
		if n.IsLocal || n.Status == "revoked" {
			continue
		}
		for _, g := range n.Groups {
			if g == groupName {
				targets = append(targets, n.PeerName)
				break
			}
		}
	}
	b.mu.Unlock()
	return b.store.ApplyGroup(ctx, groupName, targets, dryRun)
}

func newTestServer(t *testing.T) (*Server, *mockBackend, string, string) {
	t.Helper()
	password := "correct-admin-password"
	token := "static-bearer-token-0123456789"
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	backend := newMockBackend(t)
	srv, err := NewServer(config.WebUIConfig{
		Enabled:      true,
		Listen:       "127.0.0.1:8090",
		PasswordHash: string(hash),
		Token:        token,
		SessionTTL:   "1h",
	}, backend)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv, backend, password, token
}

func doReq(t *testing.T, h http.Handler, method, target string, body any, headers map[string]string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if raw, ok := body.(string); ok {
			buf.WriteString(raw)
		} else if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, target, &buf)
	req.Host = "127.0.0.1:8090"
	req.RemoteAddr = "192.0.2.10:54321"
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func loginCookie(t *testing.T, srv *Server, cred string) []*http.Cookie {
	t.Helper()
	rr := doReq(t, srv.Handler(), http.MethodPost, "/api/v1/auth/login",
		map[string]string{"credential": cred},
		map[string]string{csrfHeaderName: csrfHeaderValue}, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", rr.Code, rr.Body.String())
	}
	return rr.Result().Cookies()
}

func TestConnectionView(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}
	if out, err := exec.Command("node", "testdata/connections_test.mjs").CombinedOutput(); err != nil {
		t.Fatalf("connections_test.mjs: %v\n%s", err, out)
	}
}

func TestNodeConnections(t *testing.T) {
	srv, backend, password, _ := newTestServer(t)
	const path = "/api/v1/nodes/web-01/connections"
	cookies := loginCookie(t, srv, password)
	headers := map[string]string{csrfHeaderName: csrfHeaderValue}
	if rr := doReq(t, srv.Handler(), "POST", path, nil, headers, nil); rr.Code != 401 {
		t.Fatalf("unauthenticated status = %d", rr.Code)
	}
	if rr := doReq(t, srv.Handler(), "POST", path, nil, nil, cookies); rr.Code != 403 {
		t.Fatalf("missing CSRF header status = %d", rr.Code)
	}
	if rr := doReq(t, srv.Handler(), "POST", "/api/v1/nodes/bad%2Fname/connections", nil, headers, cookies); rr.Code != 400 {
		t.Fatalf("invalid name status = %d", rr.Code)
	}
	if rr := doReq(t, srv.Handler(), "POST", "/api/v1/nodes/bad%0Aname/connections", nil, headers, cookies); rr.Code != 400 {
		t.Fatalf("control char name status = %d", rr.Code)
	}
	edgeRR := doReq(t, srv.Handler(), "POST", "/api/v1/nodes/edge%20lab/connections", nil, headers, cookies)
	var edgeSnap NodeConnectionsResponse
	if edgeRR.Code != 200 || json.Unmarshal(edgeRR.Body.Bytes(), &edgeSnap) != nil || edgeSnap.PeerName != "edge lab" {
		t.Fatalf("spaced peername: %d %s", edgeRR.Code, edgeRR.Body)
	}
	trailRR := doReq(t, srv.Handler(), "POST", "/api/v1/nodes/edge%20lab%20/connections", nil, headers, cookies)
	var trailSnap NodeConnectionsResponse
	if trailRR.Code != 200 || json.Unmarshal(trailRR.Body.Bytes(), &trailSnap) != nil || trailSnap.PeerName != "edge lab " {
		t.Fatalf("trailing space peername: %d %s", trailRR.Code, trailRR.Body)
	}
	if rr := doReq(t, srv.Handler(), "POST", "/api/v1/nodes/%20/connections", nil, headers, cookies); rr.Code != 400 {
		t.Fatalf("whitespace-only peername status = %d", rr.Code)
	}
	rr := doReq(t, srv.Handler(), "POST", path, nil, headers, cookies)
	var snap NodeConnectionsResponse
	if rr.Code != 200 || json.Unmarshal(rr.Body.Bytes(), &snap) != nil || snap.PeerName != "web-01" ||
		len(snap.Connections) != 1 || snap.Connections[0].Direction != "Inbound" || snap.Connections[0].Streams != 2 {
		t.Fatalf("snapshot: %d %s", rr.Code, rr.Body)
	}
	for err, status := range map[error]int{ErrForbidden: 403, context.DeadlineExceeded: 504, errors.New("unreachable"): 502} {
		backend.connectionsErr = err
		if rr := doReq(t, srv.Handler(), "POST", path, nil, headers, cookies); rr.Code != status || strings.Contains(rr.Body.String(), "dest-id") {
			t.Fatalf("error %v: %d %s", err, rr.Code, rr.Body)
		}
	}
}

type pathBackendStub struct {
	*mockBackend
	calls         int
	currentAction PathActionRequest
	actionErr     error
	historyID     string
}

func (b *pathBackendStub) NodeConnectionPair(_ context.Context, observer, target string) (NodeConnectionPairResponse, error) {
	b.calls++
	return NodeConnectionPairResponse{
		Observer: ConnectionSide{PeerName: observer, Status: "ok"},
		Target:   ConnectionSide{PeerName: target, Status: "denied"},
		Rows: []ConnectionComparisonRow{{
			Status: "one_sided",
			Observer: &PeerConnection{
				PeerID: "fixture-id",
				NodeConn: NodeConn{
					RemoteAddr: "/ip4/192.0.2.14/tcp/443/wss",
				},
			},
		}},
	}, nil
}

func (b *pathBackendStub) PathStatus(_ context.Context, _ string) (PathStatusResponse, error) {
	return PathStatusResponse{Mode: "observe", Enabled: true, Supported: true}, nil
}

func (b *pathBackendStub) PathAction(_ context.Context, _ string, req PathActionRequest) (PathTask, error) {
	b.calls++
	b.currentAction = req
	return PathTask{ID: "task-fixture", Action: req.Action, Status: "pending"}, b.actionErr
}

func (b *pathBackendStub) PathHistory(_ context.Context, _ string, taskID string) ([]PathTask, error) {
	b.calls++
	b.historyID = taskID
	return nil, nil
}

func TestNodeConnectionPairAPI(t *testing.T) {
	srv, backend, password, _ := newTestServer(t)
	stub := &pathBackendStub{mockBackend: backend}
	srv.backend = stub
	cookies := loginCookie(t, srv, password)
	headers := map[string]string{csrfHeaderName: csrfHeaderValue}
	const path = "/api/v1/nodes/center/connection-pair"
	const query = "?target=edge%20lab"
	for _, tc := range []struct {
		query   string
		headers map[string]string
		cookies []*http.Cookie
		code    int
	}{
		{query, headers, nil, http.StatusUnauthorized},
		{query, nil, cookies, http.StatusForbidden},
		{query, map[string]string{csrfHeaderName: csrfHeaderValue, "Origin": "https://example.test"}, cookies, http.StatusForbidden},
		{"", headers, cookies, http.StatusBadRequest},
		{"?target=center", headers, cookies, http.StatusBadRequest},
		{"?target=edge&target=other", headers, cookies, http.StatusBadRequest},
		{"?target=bad%2Fnode", headers, cookies, http.StatusBadRequest},
		{"?target=edge&method=probe", headers, cookies, http.StatusBadRequest},
	} {
		if rr := doReq(t, srv.Handler(), "POST", path+tc.query, nil, tc.headers, tc.cookies); rr.Code != tc.code || stub.calls != 0 {
			t.Errorf("query %q: HTTP %d, calls=%d, %s", tc.query, rr.Code, stub.calls, rr.Body)
		}
	}
	rr := doReq(t, srv.Handler(), "POST", path+query, nil, headers, cookies)
	var pair NodeConnectionPairResponse
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &pair) != nil ||
		stub.calls != 1 || pair.Observer.PeerName != "center" || pair.Target.PeerName != "edge lab" ||
		pair.Target.Status != "denied" || pair.Target.PeerID != "" ||
		len(pair.Rows) != 1 || pair.Rows[0].Observer == nil || pair.Rows[0].Target != nil {
		t.Fatalf("one-sided pair: HTTP %d, calls=%d, %s", rr.Code, stub.calls, rr.Body)
	}
}

func TestPathActionsAPI(t *testing.T) {
	srv, backend, password, token := newTestServer(t)
	stub := &pathBackendStub{mockBackend: backend}
	srv.backend = stub
	cookies := loginCookie(t, srv, password)
	csrf := map[string]string{csrfHeaderName: csrfHeaderValue}
	bearer := map[string]string{"Authorization": "Bearer " + token}
	const base = "/api/v1/nodes/web-01"
	const path = base + "/path-actions"
	const payload = `{"action":"probe","ref":"baseline-fixture","request_id":"request-fixture"}`
	for _, tc := range []struct {
		name    string
		target  string
		body    string
		headers map[string]string
		cookies []*http.Cookie
		code    int
	}{
		{"anonymous", path, payload, csrf, nil, http.StatusUnauthorized},
		{"missing CSRF", path, payload, nil, cookies, http.StatusForbidden},
		{"cross origin with session", path, payload, map[string]string{csrfHeaderName: csrfHeaderValue, "Origin": "https://example.test"}, cookies, http.StatusForbidden},
		{"cross origin with Bearer", path, payload, map[string]string{"Authorization": "Bearer " + token, "Origin": "https://example.test"}, nil, http.StatusForbidden},
		{"address field", path, `{"action":"probe","ref":"baseline-fixture","request_id":"request-fixture","addr":"/ip4/192.0.2.14/udp/1234/quic-v1"}`, csrf, cookies, http.StatusBadRequest},
		{"node query", path + "?target=other", payload, csrf, cookies, http.StatusBadRequest},
		{"duplicate key", path, `{"action":"probe","action":"restore","ref":"baseline-fixture","request_id":"request-fixture"}`, csrf, cookies, http.StatusBadRequest},
		{"trailing JSON", path, payload + " {}", csrf, cookies, http.StatusBadRequest},
		{"action enum", path, strings.Replace(payload, "probe", "dial", 1), csrf, cookies, http.StatusBadRequest},
		{"invalid ref", path, strings.Replace(payload, "baseline-fixture", "host:1234", 1), csrf, cookies, http.StatusBadRequest},
		{"missing request id", path, `{"action":"optimize","ref":"baseline-fixture"}`, csrf, cookies, http.StatusBadRequest},
		{"null", path, "null", csrf, cookies, http.StatusBadRequest},
		{"oversized body", path, payload + strings.Repeat(" ", maxPathActionBytes), csrf, cookies, http.StatusRequestEntityTooLarge},
		{"invalid node", "/api/v1/nodes/node%2Fpeer/path-actions", payload, csrf, cookies, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := doReq(t, srv.Handler(), "POST", tc.target, tc.body, tc.headers, tc.cookies)
			if rr.Code != tc.code || stub.calls != 0 {
				t.Fatalf("HTTP %d, calls=%d, %s", rr.Code, stub.calls, rr.Body)
			}
		})
	}
	for _, auth := range []struct {
		headers map[string]string
		cookies []*http.Cookie
	}{
		{csrf, cookies},
		{bearer, nil},
	} {
		rr := doReq(t, srv.Handler(), "POST", path, payload, auth.headers, auth.cookies)
		var task PathTask
		if rr.Code != http.StatusAccepted || json.Unmarshal(rr.Body.Bytes(), &task) != nil || task.ID != "task-fixture" ||
			stub.currentAction != (PathActionRequest{Action: "probe", Ref: "baseline-fixture", RequestID: "request-fixture"}) {
			t.Fatalf("probe: HTTP %d, %s, received %+v", rr.Code, rr.Body, stub.currentAction)
		}
	}
	rr := doReq(t, srv.Handler(), "POST", path, payload+strings.Repeat(" ", maxPathActionBytes-len(payload)), bearer, nil)
	if rr.Code != http.StatusAccepted {
		t.Errorf("request at body limit: HTTP %d, %s", rr.Code, rr.Body)
	}

	for _, tc := range []struct {
		err        error
		statusCode int
		code       string
	}{
		{ErrDisabled, http.StatusServiceUnavailable, "disabled"},
		{ErrForbidden, http.StatusForbidden, "denied"},
		{ErrConflict, http.StatusConflict, "conflict"},
		{ErrPathBusy, http.StatusConflict, "busy"},
		{ErrPathRateLimited, http.StatusTooManyRequests, "rate_limited"},
		{ErrNotFound, http.StatusNotFound, "not_found"},
		{errors.New("tls: synthetic sensitive detail"), http.StatusInternalServerError, "failed"},
	} {
		stub.actionErr = tc.err
		rr := doReq(t, srv.Handler(), "POST", path, payload, csrf, cookies)
		var body map[string]string
		if rr.Code != tc.statusCode || json.Unmarshal(rr.Body.Bytes(), &body) != nil ||
			body["code"] != tc.code || strings.Contains(body["error"], "sensitive detail") {
			t.Errorf("error %v: HTTP %d, %s", tc.err, rr.Code, rr.Body)
		}
	}
	if rr := doReq(t, srv.Handler(), "GET", base+"/path-status", nil, nil, nil); rr.Code != http.StatusUnauthorized {
		t.Errorf("anonymous status: HTTP %d, %s", rr.Code, rr.Body)
	}
	if rr := doReq(t, srv.Handler(), "GET", base+"/path-status", nil, nil, cookies); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "observe") {
		t.Errorf("local status: HTTP %d, %s", rr.Code, rr.Body)
	}
	const history = base + "/path-history"
	if rr := doReq(t, srv.Handler(), "GET", history+"?task_id=task-fixture", nil, nil, cookies); rr.Code != http.StatusOK ||
		stub.historyID != "task-fixture" || strings.TrimSpace(rr.Body.String()) != "[]" || rr.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("task history query: HTTP %d, %s", rr.Code, rr.Body)
	}
	calls := stub.calls
	for _, query := range []string{"?task_id=", "?task_id=key&task_id=other", "?task_id=bad%2Fid", "?address=other"} {
		if rr := doReq(t, srv.Handler(), "GET", history+query, nil, nil, cookies); rr.Code != http.StatusBadRequest || stub.calls != calls {
			t.Errorf("invalid task lookup %q: HTTP %d, %s", query, rr.Code, rr.Body)
		}
	}
}

func TestStaticAssetsAndSecurityHeaders(t *testing.T) {
	srv, _, _, _ := newTestServer(t)

	// HTML shell must never be cached and must reference content-hashed CSS/JS assets.
	htmlRR := doReq(t, srv.Handler(), http.MethodGet, "/", nil, nil, nil)
	if htmlRR.Code != http.StatusOK {
		t.Fatalf("/ status=%d", htmlRR.Code)
	}
	if !strings.Contains(htmlRR.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("/ content-type=%q", htmlRR.Header().Get("Content-Type"))
	}
	if htmlRR.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("/ Cache-Control=%q, want no-store", htmlRR.Header().Get("Cache-Control"))
	}
	htmlBody := htmlRR.Body.String()
	cssRe := regexp.MustCompile(`href="(/assets/style\.[0-9a-f]{12}\.css)"`)
	jsRe := regexp.MustCompile(`src="(/assets/app\.[0-9a-f]{12}\.js)"`)
	cssMatch := cssRe.FindStringSubmatch(htmlBody)
	jsMatch := jsRe.FindStringSubmatch(htmlBody)
	if len(cssMatch) != 2 || len(jsMatch) != 2 {
		t.Fatalf("expected versioned asset URLs in index.html, css=%v js=%v", cssMatch, jsMatch)
	}

	for _, tc := range []struct {
		path string
		ct   string
		cc   string
	}{
		{"/", "text/html", "no-store"},
		{"/index.html", "text/html", "no-store"},
		{cssMatch[1], "text/css", "public, max-age=31536000, immutable"},
		{jsMatch[1], "application/javascript", "public, max-age=31536000, immutable"},
		{"/style.css", "text/css", "no-store"},
		{"/app.js", "application/javascript", "no-store"},
	} {
		rr := doReq(t, srv.Handler(), http.MethodGet, tc.path, nil, nil, nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s status=%d", tc.path, rr.Code)
		}
		if !strings.Contains(rr.Header().Get("Content-Type"), tc.ct) {
			t.Fatalf("%s content-type=%q", tc.path, rr.Header().Get("Content-Type"))
		}
		if rr.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("missing nosniff header")
		}
		if rr.Header().Get("X-Frame-Options") != "DENY" {
			t.Fatalf("missing DENY frame header")
		}
		if !strings.Contains(rr.Header().Get("Content-Security-Policy"), "script-src 'self'") {
			t.Fatalf("unexpected CSP: %q", rr.Header().Get("Content-Security-Policy"))
		}
		if rr.Header().Get("Cache-Control") != tc.cc {
			t.Fatalf("%s Cache-Control=%q, want %q", tc.path, rr.Header().Get("Cache-Control"), tc.cc)
		}
	}

	headRR := doReq(t, srv.Handler(), http.MethodHead, cssMatch[1], nil, nil, nil)
	if headRR.Code != http.StatusOK || headRR.Body.Len() != 0 || headRR.Header().Get("Content-Length") == "" {
		t.Fatalf("HEAD %s status=%d bodyLen=%d cl=%q", cssMatch[1], headRR.Code, headRR.Body.Len(), headRR.Header().Get("Content-Length"))
	}

	for _, missing := range []string{
		"/nonexistent.js",
		"/assets/style.000000000000.css",
		"/assets/app.000000000000.js",
	} {
		rr := doReq(t, srv.Handler(), http.MethodGet, missing, nil, nil, nil)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("%s expected 404, got %d", missing, rr.Code)
		}
	}
}

func TestAuthEnforcementAndLoginFlow(t *testing.T) {
	srv, _, password, token := newTestServer(t)

	// Unauthenticated status
	rr := doReq(t, srv.Handler(), http.MethodGet, "/api/v1/auth/status", nil, nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d", rr.Code)
	}
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on /api")
	}
	var st AuthStatusResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Authenticated || len(st.AuthModes) != 2 {
		t.Fatalf("unexpected auth status: %+v", st)
	}

	// Protected routes reject unauthenticated access with 401
	for _, route := range []struct{ m, p string }{
		{http.MethodGet, "/api/v1/overview"},
		{http.MethodGet, "/api/v1/nodes"},
		{http.MethodGet, "/api/v1/enroll/state"},
		{http.MethodGet, "/api/v1/configs"},
		{http.MethodPost, "/api/v1/auth/logout"},
		{http.MethodGet, "/api/v1/does-not-exist"},
	} {
		r := doReq(t, srv.Handler(), route.m, route.p, nil, map[string]string{csrfHeaderName: csrfHeaderValue}, nil)
		if r.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s status=%d, want 401", route.m, route.p, r.Code)
		}
	}

	// Login with password under X-Forwarded-Proto: https sets Secure + HttpOnly + SameSite=Strict
	rr = doReq(t, srv.Handler(), http.MethodPost, "/api/v1/auth/login",
		map[string]string{"credential": password},
		map[string]string{csrfHeaderName: csrfHeaderValue, "X-Forwarded-Proto": "https"}, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rr.Code, rr.Body.String())
	}
	cookies := rr.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 session cookie, got %d", len(cookies))
	}
	c := cookies[0]
	if c.Name != sessionCookieName || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie attributes wrong: %+v", c)
	}

	// Authenticated status & overview succeed
	rr = doReq(t, srv.Handler(), http.MethodGet, "/api/v1/overview", nil, nil, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("overview status=%d", rr.Code)
	}

	// Logout revokes session
	rr = doReq(t, srv.Handler(), http.MethodPost, "/api/v1/auth/logout", nil, map[string]string{csrfHeaderName: csrfHeaderValue}, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("logout status=%d", rr.Code)
	}
	rr = doReq(t, srv.Handler(), http.MethodGet, "/api/v1/overview", nil, nil, cookies)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("post-logout overview status=%d, want 401", rr.Code)
	}

	// Bearer token auth works for GET and POST without X-Requested-With
	rr = doReq(t, srv.Handler(), http.MethodPost, "/api/v1/nodes/web-01/ping", nil,
		map[string]string{"Authorization": "Bearer " + token}, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("bearer ping status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestLoginRateLimiterAndSessionCap(t *testing.T) {
	srv, _, password, token := newTestServer(t)
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	srv.now = func() time.Time { return now }

	for i := 0; i < loginFailuresPerMin; i++ {
		rr := doReq(t, srv.Handler(), http.MethodPost, "/api/v1/auth/login",
			map[string]string{"credential": "wrong-cred"},
			map[string]string{csrfHeaderName: csrfHeaderValue}, nil)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status=%d, want 401", i+1, rr.Code)
		}
	}

	// 11th attempt must be rate-limited even with valid token
	rr := doReq(t, srv.Handler(), http.MethodPost, "/api/v1/auth/login",
		map[string]string{"credential": token},
		map[string]string{csrfHeaderName: csrfHeaderValue}, nil)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rr.Code)
	}

	// After window expires, login succeeds
	now = now.Add(loginFailureWindow + time.Second)
	rr = doReq(t, srv.Handler(), http.MethodPost, "/api/v1/auth/login",
		map[string]string{"credential": password},
		map[string]string{csrfHeaderName: csrfHeaderValue}, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("post-window login status=%d, want 200", rr.Code)
	}

	// Session map cap stays <= maxActiveSessions
	for i := 0; i < maxActiveSessions+20; i++ {
		now = now.Add(time.Millisecond)
		if _, _, err := srv.createSession(); err != nil {
			t.Fatal(err)
		}
	}
	srv.sessionsMu.Lock()
	count := len(srv.sessions)
	srv.sessionsMu.Unlock()
	if count > maxActiveSessions {
		t.Fatalf("sessions count=%d exceeds cap %d", count, maxActiveSessions)
	}
}

func TestCSRFProtection(t *testing.T) {
	srv, _, _, token := newTestServer(t)
	cookies := loginCookie(t, srv, token)

	// Missing X-Requested-With with cookie -> 403
	rr := doReq(t, srv.Handler(), http.MethodPost, "/api/v1/nodes/web-01/ping", nil, nil, cookies)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF header status=%d, want 403", rr.Code)
	}

	// Cross-origin Origin header -> 403 even with X-Requested-With and Bearer
	rr = doReq(t, srv.Handler(), http.MethodPost, "/api/v1/nodes/web-01/ping", nil,
		map[string]string{
			"Origin":        "https://evil.example",
			csrfHeaderName:  csrfHeaderValue,
			"Authorization": "Bearer " + token,
		}, cookies)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("cross-origin status=%d, want 403", rr.Code)
	}

	// Same-origin Origin + X-Requested-With -> 200
	rr = doReq(t, srv.Handler(), http.MethodPost, "/api/v1/nodes/web-01/ping", nil,
		map[string]string{
			"Origin":       "http://127.0.0.1:8090",
			csrfHeaderName: csrfHeaderValue,
		}, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("same-origin status=%d, want 200", rr.Code)
	}
}

func TestConfigsPathSafetyRedactionAndPush(t *testing.T) {
	srv, backend, _, token := newTestServer(t)
	cookies := loginCookie(t, srv, token)
	mutHeaders := map[string]string{csrfHeaderName: csrfHeaderValue}

	// Read control config: secrets redacted, non-secret values preserved
	rr := doReq(t, srv.Handler(), http.MethodGet, "/api/v1/configs/control/center.yml", nil, nil, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("read control status=%d body=%s", rr.Code, rr.Body.String())
	}
	var ctrlResp ConfigFileResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &ctrlResp); err != nil {
		t.Fatal(err)
	}
	if !ctrlResp.ReadOnly {
		t.Fatal("control config must be readonly")
	}
	for _, secret := range []string{
		"0123456789abcdef0123456789abcdef",
		"super-secret-static-token-123456",
		"abcdef1234567890abcdef",
		"httptun-server-secret",
		"httptun-client-secret-1",
		"sshpasswordhashvalue",
	} {
		if strings.Contains(ctrlResp.Content, secret) {
			t.Fatalf("control config leaked secret %q:\n%s", secret, ctrlResp.Content)
		}
	}
	if !strings.Contains(ctrlResp.Content, redactedPlaceholder) || !strings.Contains(ctrlResp.Content, "/etc/pnet/root.crt") {
		t.Fatalf("unexpected redacted control config:\n%s", ctrlResp.Content)
	}

	// Writing/deleting control config forbidden
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/configs/control/center.yml",
		map[string]string{"content": "socks5:\n  enabled: true\n"}, mutHeaders, cookies)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("write control status=%d, want 403", rr.Code)
	}
	rr = doReq(t, srv.Handler(), http.MethodDelete, "/api/v1/configs/control/center.yml", nil, mutHeaders, cookies)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("delete control status=%d, want 403", rr.Code)
	}

	// Path traversal & invalid names rejected
	for _, bad := range []string{"..%2Fcenter", "_groups", ".hidden", "a..b", "a.", "-bad", "foo%5Cbar"} {
		rr = doReq(t, srv.Handler(), http.MethodGet, "/api/v1/configs/node/"+bad, nil, nil, cookies)
		if rr.Code != http.StatusBadRequest && rr.Code != http.StatusNotFound {
			t.Fatalf("bad name %q status=%d, want 400/404", bad, rr.Code)
		}
	}

	// Dotted peernames and underscored group names are supported
	dottedYAML := "socks5:\n  enabled: true\n  listen: 127.0.0.1:1080\n"
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/configs/node/node.example.test",
		map[string]string{"content": dottedYAML}, mutHeaders, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("write dotted node config status=%d body=%s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, srv.Handler(), http.MethodGet, "/api/v1/configs/node/node.example.test", nil, nil, cookies)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "127.0.0.1:1080") {
		t.Fatalf("read dotted node config status=%d body=%s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/configs/group/node_test",
		map[string]string{"content": dottedYAML}, mutHeaders, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("write underscored group config status=%d body=%s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, srv.Handler(), http.MethodGet, "/api/v1/configs", nil, nil, cookies)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"node.example.test"`) || !strings.Contains(rr.Body.String(), `"node_test"`) {
		t.Fatalf("list configs missing dotted/underscored names: %d %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, srv.Handler(), http.MethodDelete, "/api/v1/configs/node/node.example.test", nil, mutHeaders, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete dotted node config status=%d body=%s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, srv.Handler(), http.MethodDelete, "/api/v1/configs/group/node_test", nil, mutHeaders, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete underscored group config status=%d body=%s", rr.Code, rr.Body.String())
	}

	// Symlink rejection in config_dir
	secretFile := filepath.Join(t.TempDir(), "outside.yml")
	if err := os.WriteFile(secretFile, []byte("secret: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkPath := filepath.Join(backend.store.ConfigDir, "evil-link.yml")
	if err := os.Symlink(secretFile, symlinkPath); err != nil {
		t.Fatal(err)
	}
	rr = doReq(t, srv.Handler(), http.MethodGet, "/api/v1/configs/node/evil-link", nil, nil, cookies)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("symlink read status=%d, want 400", rr.Code)
	}
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/configs/node/evil-link",
		map[string]string{"content": "socks5:\n  enabled: true\n"}, mutHeaders, cookies)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("symlink write status=%d, want 400", rr.Code)
	}
	rr = doReq(t, srv.Handler(), http.MethodDelete, "/api/v1/configs/node/evil-link", nil, mutHeaders, cookies)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("symlink delete status=%d, want 400", rr.Code)
	}

	// Validate invalid YAML vs valid YAML
	rr = doReq(t, srv.Handler(), http.MethodPost, "/api/v1/configs/validate",
		map[string]string{"content": "unknown_key: 123\n"}, mutHeaders, cookies)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"valid":false`) {
		t.Fatalf("validate invalid got %d %s", rr.Code, rr.Body.String())
	}

	validYAML := "socks5:\n  enabled: true\n  listen: 127.0.0.1:1080\n"
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/configs/node/web-01",
		map[string]string{"content": validYAML}, mutHeaders, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("write node config status=%d body=%s", rr.Code, rr.Body.String())
	}
	var wResp ConfigWriteResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &wResp); err != nil {
		t.Fatal(err)
	}
	if !wResp.Saved || !wResp.Pushed {
		t.Fatalf("expected saved & pushed, got %+v", wResp)
	}

	// Write group template and apply dry_run + real apply
	groupYAML := "ftun:\n  - listen: 127.0.0.1:15432\n    target: $db-01/pg\n"
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/configs/group/ops",
		map[string]string{"content": groupYAML}, mutHeaders, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("write group template status=%d body=%s", rr.Code, rr.Body.String())
	}

	rr = doReq(t, srv.Handler(), http.MethodPost, "/api/v1/configs/group/ops/apply",
		map[string]bool{"dry_run": true}, mutHeaders, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("dry_run status=%d body=%s", rr.Code, rr.Body.String())
	}
	var applyRes ApplyGroupResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &applyRes); err != nil {
		t.Fatal(err)
	}
	// Excludes local node "center" and revoked "old-01"
	if len(applyRes.Targets) != 2 || applyRes.Targets[0] != "web-01" || applyRes.Targets[1] != "web-02" || len(applyRes.Applied) != 0 {
		t.Fatalf("unexpected dry_run result: %+v", applyRes)
	}

	rr = doReq(t, srv.Handler(), http.MethodPost, "/api/v1/configs/group/ops/apply",
		map[string]bool{"dry_run": false}, mutHeaders, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("apply status=%d body=%s", rr.Code, rr.Body.String())
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &applyRes); err != nil {
		t.Fatal(err)
	}
	if len(applyRes.Applied) != 2 {
		t.Fatalf("expected 2 applied, got %+v", applyRes)
	}

	// Delete node config
	rr = doReq(t, srv.Handler(), http.MethodDelete, "/api/v1/configs/node/web-02", nil, mutHeaders, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete node config status=%d body=%s", rr.Code, rr.Body.String())
	}
	if backend.store.HasNodeConfig("web-02") {
		t.Fatal("web-02 config should be deleted")
	}
}

func TestEnrollEndpointsAndBodyLimits(t *testing.T) {
	srv, backend, _, token := newTestServer(t)
	cookies := loginCookie(t, srv, token)
	mutHeaders := map[string]string{csrfHeaderName: csrfHeaderValue}

	// Enroll state
	rr := doReq(t, srv.Handler(), http.MethodGet, "/api/v1/enroll/state", nil, nil, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("enroll state status=%d", rr.Code)
	}

	// Approve pending
	rr = doReq(t, srv.Handler(), http.MethodPost, "/api/v1/enroll/approve",
		map[string]any{"ref": "req-1", "groups": []string{"ops"}}, mutHeaders, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("approve status=%d body=%s", rr.Code, rr.Body.String())
	}

	// Create & delete authkey
	rr = doReq(t, srv.Handler(), http.MethodPost, "/api/v1/enroll/authkeys",
		map[string]any{"groups": []string{"ops"}, "reusable": true, "ttl": "24h", "description": "ci"}, mutHeaders, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("create authkey status=%d body=%s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, srv.Handler(), http.MethodDelete, "/api/v1/enroll/authkeys/ak-new", nil, mutHeaders, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete authkey status=%d body=%s", rr.Code, rr.Body.String())
	}

	// Revoke node
	rr = doReq(t, srv.Handler(), http.MethodPost, "/api/v1/enroll/revoke",
		map[string]string{"peername": "web-01"}, mutHeaders, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("revoke status=%d body=%s", rr.Code, rr.Body.String())
	}

	// Oversized JSON body (> 64 KiB) rejected with 413
	bigCred := strings.Repeat("a", maxJSONBodyBytes+1024)
	rr = doReq(t, srv.Handler(), http.MethodPost, "/api/v1/enroll/revoke",
		map[string]string{"peername": bigCred}, mutHeaders, cookies)
	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized json status=%d, want 413", rr.Code)
	}

	// When enroll disabled, state returns enabled=false and mutations return 503
	backend.mu.Lock()
	backend.enrollEnabled = false
	backend.mu.Unlock()
	rr = doReq(t, srv.Handler(), http.MethodGet, "/api/v1/enroll/state", nil, nil, cookies)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"enabled":false`) {
		t.Fatalf("disabled enroll state: %d %s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, srv.Handler(), http.MethodPost, "/api/v1/enroll/revoke",
		map[string]string{"peername": "web-02"}, mutHeaders, cookies)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled revoke status=%d, want 503", rr.Code)
	}
}

func TestConcurrentRequestsRaceSafe(t *testing.T) {
	srv, backend, _, token := newTestServer(t)
	backend.pingErr = errors.New("unreachable")
	cookies := loginCookie(t, srv, token)

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			doReq(t, srv.Handler(), http.MethodGet, "/api/v1/overview", nil, nil, cookies)
			doReq(t, srv.Handler(), http.MethodGet, "/api/v1/nodes", nil, nil, cookies)
			doReq(t, srv.Handler(), http.MethodGet, "/api/v1/enroll/state", nil, nil, cookies)
			doReq(t, srv.Handler(), http.MethodPost, "/api/v1/nodes/web-01/ping", nil,
				map[string]string{csrfHeaderName: csrfHeaderValue}, cookies)
		}(i)
	}
	wg.Wait()
}

func TestConfigStoreSymlinkAncestorsAndSizeCap(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real-configs")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realDir, "web-01.yml"), []byte("socks5:\n  enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Symlinked config_dir rejected by HasNodeConfig, List, Read
	symlinkedConfigDir := filepath.Join(base, "link-configs")
	if err := os.Symlink(realDir, symlinkedConfigDir); err != nil {
		t.Fatal(err)
	}
	storeLinkRoot := &ConfigStore{ConfigDir: symlinkedConfigDir}
	if storeLinkRoot.HasNodeConfig("web-01") {
		t.Fatal("HasNodeConfig must return false when config_dir is a symlink")
	}
	if _, err := storeLinkRoot.Read("node", "web-01"); !errors.Is(err, ErrSymlink) {
		t.Fatalf("Read on symlinked config_dir err=%v, want ErrSymlink", err)
	}
	if _, err := storeLinkRoot.List(); !errors.Is(err, ErrSymlink) {
		t.Fatalf("List on symlinked config_dir err=%v, want ErrSymlink", err)
	}

	// 2. Symlinked config_dir/_groups rejected by Read, Write, Delete, List
	outsideGroups := filepath.Join(base, "outside-groups")
	if err := os.MkdirAll(outsideGroups, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideGroups, "ops.yml"), []byte("socks5:\n  enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideGroups, filepath.Join(realDir, "_groups")); err != nil {
		t.Fatal(err)
	}
	storeRealRoot := &ConfigStore{ConfigDir: realDir}
	if _, err := storeRealRoot.Read("group", "ops"); !errors.Is(err, ErrSymlink) {
		t.Fatalf("Read on symlinked _groups err=%v, want ErrSymlink", err)
	}
	if _, err := storeRealRoot.Write(context.Background(), "group", "ops", "socks5:\n  enabled: true\n"); !errors.Is(err, ErrSymlink) {
		t.Fatalf("Write on symlinked _groups err=%v, want ErrSymlink", err)
	}
	if err := storeRealRoot.Delete(context.Background(), "group", "ops"); !errors.Is(err, ErrSymlink) {
		t.Fatalf("Delete on symlinked _groups err=%v, want ErrSymlink", err)
	}
	if _, err := storeRealRoot.List(); !errors.Is(err, ErrSymlink) {
		t.Fatalf("List on symlinked _groups err=%v, want ErrSymlink", err)
	}

	// 3. Oversized file read rejected by size cap
	oversized := bytes.Repeat([]byte("#"), maxYAMLBodyBytes+16)
	if err := os.WriteFile(filepath.Join(realDir, "huge.yml"), oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := storeRealRoot.Read("node", "huge"); err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Fatalf("Read oversized file err=%v, want size cap error", err)
	}
}

func TestRedactControlConfigProxyUserinfoAndAnchors(t *testing.T) {
	raw := `
x-defaults: &shared_secrets
  token: "anchor-webui-token-secret"
  auth_token: "anchor-httptun-secret"
  socks5_proxy: "socks5://alice:topsecret@10.0.0.5:1080"

x-obfs: &obfs_anchor "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"

web_ui:
  enabled: true
  <<: *shared_secrets

p2p:
  ca_files: [/etc/pnet/ca.crt]
  obfs_key: *obfs_anchor

http_proxy:
  enabled: true
  socks5_proxy: "socks5://proxyuser:proxypass@127.0.0.1:9050"

socks5:
  enabled: true
  username: socks-user
  password: socks-secret
  upstream: 127.0.0.1:1080
  upstream_password: upstream-secret

ftun:
  - listen: 127.0.0.1:8080
    target: 10.0.0.2:80
    socks5_proxy: "socks5://ftunuser:ftunpass@10.0.0.9:1080"

httptun:
  enabled: true
  server:
    enabled: true
    <<: *shared_secrets
  clients:
    - name: c1
      <<: *shared_secrets
    - name: c2
      auth_token: "direct-client-secret"
      socks5_proxy: "socks5://bob:bobpass@192.0.2.1:1080"
`
	outBytes, err := RedactControlConfig([]byte(raw))
	if err != nil {
		t.Fatalf("RedactControlConfig: %v", err)
	}
	out := string(outBytes)
	for _, secret := range []string{
		"anchor-webui-token-secret",
		"anchor-httptun-secret",
		"deadbeefdeadbeef",
		"topsecret",
		"alice",
		"proxypass",
		"proxyuser",
		"ftunpass",
		"ftunuser",
		"direct-client-secret",
		"bobpass",
		"bob",
		"socks-secret",
		"upstream-secret",
	} {
		if strings.Contains(out, secret) {
			t.Fatalf("redacted output leaked %q:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, "REDACTED:REDACTED@192.0.2.1:1080") || !strings.Contains(out, "REDACTED:REDACTED@10.0.0.5:1080") {
		t.Fatalf("expected scrubbed socks5_proxy hosts preserved:\n%s", out)
	}
}

func TestRedactControlConfigSOCKS5WhitespacePassword(t *testing.T) {
	raw := []byte("socks5:\n  enabled: true\n  username: alice\n  password: \" \\t \"\n")
	out, err := RedactControlConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	var cfg config.Config
	if err := yaml.Unmarshal(out, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Socks5.Password != redactedPlaceholder {
		t.Fatal("SOCKS5 whitespace password was not redacted")
	}
}

func TestParallelLoginBurstRateLimitAndOver72BytePassword(t *testing.T) {
	srv, _, password, _ := newTestServer(t)

	// >72-byte password sharing the same 72-byte prefix must be rejected without bcrypt truncation
	longBase := strings.Repeat("A", 72)
	longHash, err := bcrypt.GenerateFromPassword([]byte(longBase), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	longSrv, err := NewServer(config.WebUIConfig{
		Enabled:      true,
		PasswordHash: string(longHash),
	}, newMockBackend(t))
	if err != nil {
		t.Fatal(err)
	}
	rr := doReq(t, longSrv.Handler(), http.MethodPost, "/api/v1/auth/login",
		map[string]string{"credential": longBase + "extra-bytes"},
		map[string]string{csrfHeaderName: csrfHeaderValue}, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf(">72 byte password status=%d, want 401", rr.Code)
	}

	// Parallel burst of 20 wrong logins from the same IP: at most loginFailuresPerMin (10) get 401, rest get 429
	const total = 20
	codes := make(chan int, total)
	var wg sync.WaitGroup
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := doReq(t, srv.Handler(), http.MethodPost, "/api/v1/auth/login",
				map[string]string{"credential": "wrong-burst-password"},
				map[string]string{csrfHeaderName: csrfHeaderValue}, nil)
			codes <- res.Code
		}()
	}
	wg.Wait()
	close(codes)

	var count401, count429 int
	for c := range codes {
		switch c {
		case http.StatusUnauthorized:
			count401++
		case http.StatusTooManyRequests:
			count429++
		default:
			t.Fatalf("unexpected status code in burst: %d", c)
		}
	}
	if count401 != loginFailuresPerMin || count429 != total-loginFailuresPerMin {
		t.Fatalf("burst counts: 401=%d 429=%d, want 401=%d 429=%d",
			count401, count429, loginFailuresPerMin, total-loginFailuresPerMin)
	}
	// Even a valid password from the same IP is blocked until the window resets
	rr = doReq(t, srv.Handler(), http.MethodPost, "/api/v1/auth/login",
		map[string]string{"credential": password},
		map[string]string{csrfHeaderName: csrfHeaderValue}, nil)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("post-burst valid password status=%d, want 429", rr.Code)
	}
}

func TestSessionTTLExpirationAndEviction(t *testing.T) {
	srv, _, _, token := newTestServer(t)
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	srv.now = func() time.Time { return now }

	cookies := loginCookie(t, srv, token)
	rr := doReq(t, srv.Handler(), http.MethodGet, "/api/v1/overview", nil, nil, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("before expiry status=%d, want 200", rr.Code)
	}

	// Advance clock past sessionTTL (1h)
	now = now.Add(time.Hour + time.Second)
	rr = doReq(t, srv.Handler(), http.MethodGet, "/api/v1/overview", nil, nil, cookies)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("after expiry status=%d, want 401", rr.Code)
	}
	srv.sessionsMu.Lock()
	remaining := len(srv.sessions)
	srv.sessionsMu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected expired session evicted, remaining=%d", remaining)
	}
}

func TestConfigsWithoutConfigDirAndWithoutConfigAdmin(t *testing.T) {
	srv, backend, _, token := newTestServer(t)
	cookies := loginCookie(t, srv, token)
	mutHeaders := map[string]string{csrfHeaderName: csrfHeaderValue}

	// Case 1: HasConfigAdmin == false -> write succeeds with saved=true, pushed=false
	backend.store.HasConfigAdmin = false
	rr := doReq(t, srv.Handler(), http.MethodPut, "/api/v1/configs/node/web-01",
		map[string]string{"content": "socks5:\n  enabled: true\n"}, mutHeaders, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("write without config-admin status=%d body=%s", rr.Code, rr.Body.String())
	}
	var wResp ConfigWriteResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &wResp); err != nil {
		t.Fatal(err)
	}
	if !wResp.Saved || wResp.Pushed {
		t.Fatalf("expected saved=true pushed=false, got %+v", wResp)
	}

	// Case 2: ConfigDir == "" -> write/delete return 503, control read still 200
	backend.store.ConfigDir = ""
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/configs/node/web-01",
		map[string]string{"content": "socks5:\n  enabled: true\n"}, mutHeaders, cookies)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("write without config_dir status=%d, want 503", rr.Code)
	}
	rr = doReq(t, srv.Handler(), http.MethodDelete, "/api/v1/configs/node/web-01", nil, mutHeaders, cookies)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("delete without config_dir status=%d, want 503", rr.Code)
	}
	rr = doReq(t, srv.Handler(), http.MethodGet, "/api/v1/configs/control/center.yml", nil, nil, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("control read without config_dir status=%d, want 200", rr.Code)
	}

	// Tightened Origin checks: non-http scheme and userinfo rejected
	for _, badOrigin := range []string{"javascript://127.0.0.1:8090", "http://user@127.0.0.1:8090"} {
		rr = doReq(t, srv.Handler(), http.MethodPost, "/api/v1/nodes/web-01/ping", nil,
			map[string]string{"Origin": badOrigin, csrfHeaderName: csrfHeaderValue}, cookies)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("bad origin %q status=%d, want 403", badOrigin, rr.Code)
		}
	}
}

func TestConfigsACLCRUDValidateSymlinkAndHook(t *testing.T) {
	srv, backend, _, token := newTestServer(t)
	cookies := loginCookie(t, srv, token)
	mutHeaders := map[string]string{csrfHeaderName: csrfHeaderValue}

	// Initially has_acl is false and GET returns 404.
	rr := doReq(t, srv.Handler(), http.MethodGet, "/api/v1/configs", nil, nil, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("list configs status=%d", rr.Code)
	}
	var listResp ConfigListResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.HasACL {
		t.Fatal("expected has_acl=false initially")
	}

	rr = doReq(t, srv.Handler(), http.MethodGet, "/api/v1/configs/acl/_acl.yml", nil, nil, cookies)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("GET missing _acl.yml status=%d, want 404", rr.Code)
	}

	// Bad name under acl scope rejected with 400.
	rr = doReq(t, srv.Handler(), http.MethodGet, "/api/v1/configs/acl/other.yml", nil, nil, cookies)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("GET bad acl name status=%d, want 400", rr.Code)
	}

	// Validate endpoint with scope="acl"
	validACL := "default_policy: same-group\ngroups:\n  temp:\n    - temp.example.test\nacls:\n  - action: accept\n    src: ['group:temp']\n    dst: ['peer:center:control']\n"
	rr = doReq(t, srv.Handler(), http.MethodPost, "/api/v1/configs/validate",
		map[string]string{"scope": "acl", "content": validACL}, mutHeaders, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("validate valid acl status=%d body=%s", rr.Code, rr.Body.String())
	}
	var valResp ConfigValidateResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &valResp); err != nil {
		t.Fatal(err)
	}
	if !valResp.Valid {
		t.Fatalf("expected valid acl, got error=%q", valResp.Error)
	}

	// Validate invalid ACL (unknown field / bad dst)
	rr = doReq(t, srv.Handler(), http.MethodPost, "/api/v1/configs/validate",
		map[string]string{"scope": "acl", "content": "default_policy: invalid\n"}, mutHeaders, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("validate invalid acl status=%d", rr.Code)
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &valResp); err != nil {
		t.Fatal(err)
	}
	if valResp.Valid {
		t.Fatal("expected invalid acl to fail validation")
	}

	// PUT invalid ACL returns 400
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/configs/acl/_acl.yml",
		map[string]string{"content": "acls:\n  - action: accept\n    src: ['bad']\n    dst: ['*']\n"}, mutHeaders, cookies)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("PUT invalid acl status=%d, want 400", rr.Code)
	}

	// PUT valid ACL writes file, triggers OnACLChanged, and shows has_acl=true
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/configs/acl/_acl.yml",
		map[string]string{"content": validACL}, mutHeaders, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT valid acl status=%d body=%s", rr.Code, rr.Body.String())
	}
	var writeResp ConfigWriteResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &writeResp); err != nil {
		t.Fatal(err)
	}
	if !writeResp.Saved || !writeResp.Pushed {
		t.Fatalf("expected saved=true pushed=true, got %+v", writeResp)
	}
	backend.mu.Lock()
	aclCalls := backend.aclChanged
	backend.mu.Unlock()
	if aclCalls != 1 {
		t.Fatalf("expected OnACLChanged called 1 time, got %d", aclCalls)
	}

	// List shows has_acl=true and does NOT list _acl in nodes
	rr = doReq(t, srv.Handler(), http.MethodGet, "/api/v1/configs", nil, nil, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("list after PUT status=%d", rr.Code)
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if !listResp.HasACL {
		t.Fatal("expected has_acl=true after PUT")
	}
	for _, n := range listResp.Nodes {
		if n.Name == "_acl" || n.Label == "_acl.yml" {
			t.Fatalf("_acl.yml must not appear in nodes list: %+v", listResp.Nodes)
		}
	}

	// GET _acl.yml returns saved content
	rr = doReq(t, srv.Handler(), http.MethodGet, "/api/v1/configs/acl/_acl.yml", nil, nil, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET _acl.yml status=%d", rr.Code)
	}
	var fileResp ConfigFileResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &fileResp); err != nil {
		t.Fatal(err)
	}
	if fileResp.Scope != "acl" || fileResp.Name != "_acl.yml" || fileResp.Content != validACL {
		t.Fatalf("unexpected GET _acl.yml response: %+v", fileResp)
	}

	// DELETE _acl.yml removes file and triggers OnACLChanged
	rr = doReq(t, srv.Handler(), http.MethodDelete, "/api/v1/configs/acl/_acl.yml", nil, mutHeaders, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("DELETE _acl.yml status=%d body=%s", rr.Code, rr.Body.String())
	}
	backend.mu.Lock()
	aclCalls = backend.aclChanged
	backend.mu.Unlock()
	if aclCalls != 2 {
		t.Fatalf("expected OnACLChanged called 2 times after delete, got %d", aclCalls)
	}

	// Symlink rejection on _acl.yml (GET, PUT, DELETE)
	outside := filepath.Join(t.TempDir(), "outside-acl.yml")
	if err := os.WriteFile(outside, []byte(validACL), 0o600); err != nil {
		t.Fatal(err)
	}
	aclPath := filepath.Join(backend.store.ConfigDir, aclFileName)
	if err := os.Symlink(outside, aclPath); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}
	rr = doReq(t, srv.Handler(), http.MethodGet, "/api/v1/configs/acl/_acl.yml", nil, nil, cookies)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("GET symlink _acl.yml status=%d, want 400", rr.Code)
	}
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/configs/acl/_acl.yml",
		map[string]string{"content": validACL}, mutHeaders, cookies)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("PUT symlink _acl.yml status=%d, want 400", rr.Code)
	}
	rr = doReq(t, srv.Handler(), http.MethodDelete, "/api/v1/configs/acl/_acl.yml", nil, mutHeaders, cookies)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("DELETE symlink _acl.yml status=%d, want 400", rr.Code)
	}
}

func TestNodeDisplayNameAndUpdateGroupsEndpoints(t *testing.T) {
	srv, backend, password, _ := newTestServer(t)
	backend.mu.Lock()
	backend.enrollEnabled = true
	backend.nodes = []NodeItem{
		{PeerName: "center", PeerID: "12D3KooWCenter", Status: "online", IsLocal: true, Groups: []string{"ops"}},
		{PeerName: "temp.example.test", PeerID: "12D3KooWTemp", Status: "online", Enrolled: true, Groups: []string{"corp_temp"}},
		{PeerName: "offline-peer", PeerID: "12D3KooWOff", Status: "online", Enrolled: false, Groups: []string{"ops"}},
		{PeerName: "revoked-peer", PeerID: "12D3KooWRev", Status: "revoked", Enrolled: true, Groups: []string{"ops"}},
	}
	backend.mu.Unlock()

	cookies := loginCookie(t, srv, password)
	mutHeaders := map[string]string{csrfHeaderName: csrfHeaderValue}

	// Missing CSRF header rejected on PUT /display-name and PUT /groups
	rr := doReq(t, srv.Handler(), http.MethodPut, "/api/v1/nodes/temp.example.test/display-name",
		map[string]string{"display_name": "测试节点"}, nil, cookies)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF display-name status=%d, want 403", rr.Code)
	}
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/nodes/temp.example.test/groups",
		map[string]any{"groups": []string{"ops"}}, nil, cookies)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF groups status=%d, want 403", rr.Code)
	}

	// Valid Unicode display name on local or remote node
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/nodes/temp.example.test/display-name",
		map[string]string{"display_name": "  公司临时节点 🌐  "}, mutHeaders, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT display-name status=%d body=%s", rr.Code, rr.Body.String())
	}
	var dnResp NodeDisplayNameResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &dnResp); err != nil {
		t.Fatal(err)
	}
	if dnResp.PeerName != "temp.example.test" || dnResp.DisplayName != "公司临时节点 🌐" {
		t.Fatalf("unexpected display-name resp: %+v", dnResp)
	}

	// Validation errors: control characters & >64 runes & unknown peername
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/nodes/temp.example.test/display-name",
		map[string]string{"display_name": "bad\nname"}, mutHeaders, cookies)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("control char display-name status=%d, want 400", rr.Code)
	}
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/nodes/temp.example.test/display-name",
		map[string]string{"display_name": strings.Repeat("字", 65)}, mutHeaders, cookies)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("oversized display-name status=%d, want 400", rr.Code)
	}
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/nodes/missing-node/display-name",
		map[string]string{"display_name": "ok"}, mutHeaders, cookies)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("unknown node display-name status=%d, want 404", rr.Code)
	}
	if _, err := ValidatePeerPathName("."); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("ValidatePeerPathName(\".\") err = %v, want ErrInvalidName", err)
	}
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/nodes/%2E/display-name",
		map[string]string{"display_name": "ok"}, mutHeaders, cookies)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("dot peername status=%d, want 400", rr.Code)
	}

	// Clearing display name succeeds
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/nodes/temp.example.test/display-name",
		map[string]string{"display_name": "   "}, mutHeaders, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("clear display-name status=%d", rr.Code)
	}

	// Update groups validation & status codes
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/nodes/temp.example.test/groups",
		map[string]any{"groups": []string{}}, mutHeaders, cookies)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("empty groups status=%d, want 400", rr.Code)
	}
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/nodes/offline-peer/groups",
		map[string]any{"groups": []string{"ops"}}, mutHeaders, cookies)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("non-enrolled node groups status=%d, want 404", rr.Code)
	}
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/nodes/revoked-peer/groups",
		map[string]any{"groups": []string{"ops"}}, mutHeaders, cookies)
	if rr.Code != http.StatusConflict {
		t.Fatalf("revoked node groups status=%d, want 409", rr.Code)
	}
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/nodes/temp.example.test/groups",
		map[string]any{"groups": []string{"ops", "prod"}}, mutHeaders, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("valid UpdateGroups status=%d body=%s", rr.Code, rr.Body.String())
	}
	var rec enroll.NodeRecord
	if err := json.Unmarshal(rr.Body.Bytes(), &rec); err != nil {
		t.Fatal(err)
	}
	if len(rec.Groups) != 2 || rec.Groups[0] != "ops" || rec.Groups[1] != "prod" {
		t.Fatalf("unexpected record: %+v", rec)
	}
}

func TestNodeMetaStorePersistenceAndSymlinkProtection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "webui-meta.json")
	ms, err := NewNodeMetaStore(path)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := ms.SetDisplayName("center", " 北京中心节点 ")
	if err != nil || saved != "北京中心节点" {
		t.Fatalf("SetDisplayName = (%q, %v)", saved, err)
	}
	if got := ms.GetDisplayName("center"); got != "北京中心节点" {
		t.Fatalf("GetDisplayName = %q", got)
	}

	reloaded, err := NewNodeMetaStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.GetDisplayName("center"); got != "北京中心节点" {
		t.Fatalf("reloaded GetDisplayName = %q", got)
	}
	if _, err := reloaded.SetDisplayName("center", ""); err != nil {
		t.Fatal(err)
	}
	reloaded2, err := NewNodeMetaStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded2.GetDisplayName("center"); got != "" {
		t.Fatalf("expected cleared display name, got %q", got)
	}

	symPath := filepath.Join(t.TempDir(), "sym-meta.json")
	outside := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outside, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, symPath); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, err := NewNodeMetaStore(symPath); !errors.Is(err, ErrSymlink) {
		t.Fatalf("expected ErrSymlink loading symlinked meta file, got %v", err)
	}

	realDir := t.TempDir()
	symParent := filepath.Join(t.TempDir(), "sym-dir")
	if err := os.Symlink(realDir, symParent); err != nil {
		t.Skipf("symlink dir unsupported: %v", err)
	}
	if _, err := NewNodeMetaStore(filepath.Join(symParent, "webui-meta.json")); !errors.Is(err, ErrSymlink) {
		t.Fatalf("expected ErrSymlink loading meta store inside symlinked dir, got %v", err)
	}
	msDirCheck := &NodeMetaStore{path: filepath.Join(symParent, "webui-meta.json"), displayNames: make(map[string]string)}
	if _, err := msDirCheck.SetDisplayName("center", "alias"); !errors.Is(err, ErrSymlink) {
		t.Fatalf("expected ErrSymlink saving meta store inside symlinked dir, got %v", err)
	}
}

func TestPUTNodePeernameRenamesEnrolledNode(t *testing.T) {
	srv, backend, _, token := newTestServer(t)
	backend.enrollEnabled = true
	backend.nodes = []NodeItem{{PeerName: "leaf-a", Enrolled: true, Status: "active", Groups: []string{"ops"}}}
	backend.store.ConfigDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(backend.store.ConfigDir, "leaf-a.yml"), []byte("x: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bearer := map[string]string{"Authorization": "Bearer " + token}
	rr := doReq(t, srv.Handler(), http.MethodPut, "/api/v1/nodes/leaf-a/peername",
		map[string]string{"peername": "leaf-b"}, bearer, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, srv.Handler(), http.MethodGet, "/api/v1/nodes", nil, bearer, nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"peername":"leaf-b"`) {
		t.Fatalf("nodes list: %s", rr.Body.String())
	}
	if _, err := os.Stat(filepath.Join(backend.store.ConfigDir, "leaf-b.yml")); err != nil {
		t.Fatalf("config file not renamed: %v", err)
	}
}

func TestPartialSaveRenameSucceedsGroupsFail(t *testing.T) {
	srv, backend, _, token := newTestServer(t)
	backend.enrollEnabled = true
	backend.updateGroupsErr = errors.New("groups backend down")
	backend.nodes = []NodeItem{{PeerName: "leaf-a", Enrolled: true, Status: "active", Groups: []string{"ops"}}}
	backend.store.ConfigDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(backend.store.ConfigDir, "leaf-a.yml"), []byte("x: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bearer := map[string]string{"Authorization": "Bearer " + token}
	rr := doReq(t, srv.Handler(), http.MethodPut, "/api/v1/nodes/leaf-a/peername",
		map[string]string{"peername": "leaf-b"}, bearer, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("rename status=%d", rr.Code)
	}
	rr = doReq(t, srv.Handler(), http.MethodPut, "/api/v1/nodes/leaf-b/groups",
		map[string]any{"groups": []string{"db"}}, bearer, nil)
	if rr.Code != http.StatusBadRequest && rr.Code != http.StatusInternalServerError {
		t.Fatalf("groups status=%d body=%s", rr.Code, rr.Body.String())
	}
	rr = doReq(t, srv.Handler(), http.MethodGet, "/api/v1/nodes", nil, bearer, nil)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"peername":"leaf-b"`) {
		t.Fatalf("list should show renamed peer: %s", rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `"groups":["ops"]`) {
		t.Fatalf("groups should remain pre-edit value: %s", rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `"peername":"leaf-b"`) {
		t.Fatalf("list should show server-confirmed peername: %s", rr.Body.String())
	}
}
