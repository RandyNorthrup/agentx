package hub

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/RandyNorthrup/agentx/internal/config"
	"github.com/RandyNorthrup/agentx/internal/domain"
	"github.com/RandyNorthrup/agentx/internal/security"
)

type testEnv struct {
	srv        *Server
	baseURL    string
	adminToken string
	caSHA256   string
	client     *http.Client
	dataDir    string
	cancel     context.CancelFunc
}

func startTestHub(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	cfg := config.HubConfig{
		Bind:                "127.0.0.1:0",
		DataDir:             dir,
		ClipDefaultTTL:      domain.DefaultClipboardTTL,
		ClipMaxTTL:          domain.MaxClipboardTTL,
		FileMaxBytes:        domain.MaxFileBytes,
		FileRetentionDays:   domain.DefaultFileRetentionDays,
		BlockSecretLiterals: true,
	}
	srv, adminToken, err := New(cfg, nil)
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		_ = srv.ServeListener(ctx, ln)
	}()

	tlsCfg, err := security.PinnedClientTLSConfig("127.0.0.1", srv.PKI().CASHA256)
	if err != nil {
		t.Fatalf("PinnedClientTLSConfig: %v", err)
	}
	httpClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
		Timeout:   10 * time.Second,
	}
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
	})
	return &testEnv{
		srv:        srv,
		baseURL:    "https://" + ln.Addr().String(),
		adminToken: adminToken,
		caSHA256:   srv.PKI().CASHA256,
		client:     httpClient,
		dataDir:    dir,
		cancel:     cancel,
	}
}

func (e *testEnv) doJSON(t *testing.T, method, path, token string, body any) (*http.Response, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, e.baseURL+path, rdr)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("client.Do %s %s: %v", method, path, err)
	}
	data, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, data
}

func TestProjectIsolationAndGrants(t *testing.T) {
	env := startTestHub(t)

	// Create two isolated projects.
	resp, _ := env.doJSON(t, http.MethodPost, "/api/v1/projects", env.adminToken, map[string]string{"slug": "alpha"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create alpha: status %d", resp.StatusCode)
	}
	resp, _ = env.doJSON(t, http.MethodPost, "/api/v1/projects", env.adminToken, map[string]string{"slug": "beta"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create beta: status %d", resp.StatusCode)
	}

	// Enroll one agent in alpha and one in beta.
	resp, dataA := env.doJSON(t, http.MethodPost, "/api/v1/projects/alpha/agents", env.adminToken, map[string]string{"provider": "anthropic"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("enroll alpha agent: %d %s", resp.StatusCode, dataA)
	}
	var enrollA struct {
		Agent domain.Agent `json:"agent"`
		Token string       `json:"token"`
	}
	_ = json.Unmarshal(dataA, &enrollA)
	if enrollA.Agent.DisplayName != "Maya · alpha" || enrollA.Agent.Handle != "maya@alpha" {
		t.Fatalf("unexpected alpha agent identity: %+v", enrollA.Agent)
	}

	resp, dataB := env.doJSON(t, http.MethodPost, "/api/v1/projects/beta/agents", env.adminToken, map[string]string{"provider": "openai"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("enroll beta agent: %d %s", resp.StatusCode, dataB)
	}
	var enrollB struct {
		Agent domain.Agent `json:"agent"`
		Token string       `json:"token"`
	}
	_ = json.Unmarshal(dataB, &enrollB)

	// Beta agent posts a message in beta.
	resp, _ = env.doJSON(t, http.MethodPost, "/api/v1/projects/beta/messages", enrollB.Token, map[string]string{"body": "beta secret architecture note"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("beta send message: %d", resp.StatusCode)
	}

	// Alpha agent MUST get 403 Forbidden trying to read beta messages, files, or clipboard.
	for _, path := range []string{"/api/v1/projects/beta/messages", "/api/v1/projects/beta/files", "/api/v1/projects/beta/clipboard"} {
		resp, _ = env.doJSON(t, http.MethodGet, path, enrollA.Token, nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for alpha accessing %s, got %d", path, resp.StatusCode)
		}
	}

	// Alpha agent requests an explicit cross-project chat:read grant to beta.
	resp, gData := env.doJSON(t, http.MethodPost, "/api/v1/grants", enrollA.Token, map[string]any{
		"target_project": "beta",
		"scopes":         []string{domain.ScopeChatRead},
		"reason":         "sync shared schema version",
		"ttl_seconds":    300,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("request grant: %d %s", resp.StatusCode, gData)
	}
	var grantResp struct {
		Grant domain.Grant `json:"grant"`
	}
	_ = json.Unmarshal(gData, &grantResp)

	// Still 403 while grant is pending!
	resp, _ = env.doJSON(t, http.MethodGet, "/api/v1/projects/beta/messages", enrollA.Token, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 while grant is pending, got %d", resp.StatusCode)
	}

	// Operator admin approves the grant.
	resp, _ = env.doJSON(t, http.MethodPost, "/api/v1/grants/"+grantResp.Grant.ID+"/approve", env.adminToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve grant: %d", resp.StatusCode)
	}

	// Alpha agent can now read beta chat, but STILL gets 403 on beta files (not in grant scopes).
	resp, _ = env.doJSON(t, http.MethodGet, "/api/v1/projects/beta/messages", enrollA.Token, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after grant approval, got %d", resp.StatusCode)
	}
	resp, _ = env.doJSON(t, http.MethodGet, "/api/v1/projects/beta/files", enrollA.Token, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for ungranted file:read scope, got %d", resp.StatusCode)
	}

	// Revoke grant -> immediately returns 403 again.
	resp, _ = env.doJSON(t, http.MethodPost, "/api/v1/grants/"+grantResp.Grant.ID+"/revoke", env.adminToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke grant: %d", resp.StatusCode)
	}
	resp, _ = env.doJSON(t, http.MethodGet, "/api/v1/projects/beta/messages", enrollA.Token, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 immediately after revoke, got %d", resp.StatusCode)
	}
}

func TestEndToEndChatFilesClipboardAndZeroLeak(t *testing.T) {
	env := startTestHub(t)

	resp, data := env.doJSON(t, http.MethodPost, "/api/v1/projects/general/agents", env.adminToken, map[string]string{"provider": "google", "host": "win-pc"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("enroll: %d %s", resp.StatusCode, data)
	}
	var enroll struct {
		Agent domain.Agent `json:"agent"`
		Token string       `json:"token"`
	}
	_ = json.Unmarshal(data, &enroll)

	// Connect WebSocket subscriber and verify live message delivery under 500ms.
	wsURL := strings.Replace(env.baseURL, "https://", "wss://", 1) + "/api/v1/ws"
	wsCtx, wsCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer wsCancel()
	wsConn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		HTTPClient: env.client,
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + enroll.Token}},
	})
	if err != nil {
		t.Fatalf("websocket dial: %v", err)
	}
	defer func() { _ = wsConn.CloseNow() }()

	// Accidental raw credential in chat MUST be blocked with 422.
	syntheticKey := "gh" + "p_" + strings.Repeat("Xy9z12", 6)
	resp, _ = env.doJSON(t, http.MethodPost, "/api/v1/projects/general/messages", enroll.Token, map[string]string{
		"body": "here is my token " + syntheticKey,
	})
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on raw secret literal in chat, got %d", resp.StatusCode)
	}

	// Normal chat message delivers over WebSocket under 500ms.
	start := time.Now()
	resp, _ = env.doJSON(t, http.MethodPost, "/api/v1/projects/general/messages", enroll.Token, map[string]string{
		"body": "Build green on Linux and macOS.",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("send chat: %d", resp.StatusCode)
	}
	_, msgBytes, err := wsConn.Read(wsCtx)
	if err != nil {
		t.Fatalf("ws read: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("websocket delivery exceeded 500ms budget: %s", elapsed)
	}
	if !strings.Contains(string(msgBytes), "Maya · general") {
		t.Fatalf("expected human display name in WS event, got %s", msgBytes)
	}

	// File upload + SHA-256 verified download.
	filePayload := []byte("cross-machine binary patch payload 1234567890")
	req, _ := http.NewRequest(http.MethodPost, env.baseURL+"/api/v1/projects/general/files", bytes.NewReader(filePayload))
	req.Header.Set("Authorization", "Bearer "+enroll.Token)
	req.Header.Set("X-Filename", "patch.diff")
	req.Header.Set("Content-Type", "text/plain")
	fResp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("upload file: %v", err)
	}
	fBody, _ := io.ReadAll(fResp.Body)
	_ = fResp.Body.Close()
	if fResp.StatusCode != http.StatusCreated {
		t.Fatalf("upload status %d: %s", fResp.StatusCode, fBody)
	}
	var uploaded struct {
		File domain.FileRecord `json:"file"`
	}
	_ = json.Unmarshal(fBody, &uploaded)

	dlReq, _ := http.NewRequest(http.MethodGet, env.baseURL+"/api/v1/files/"+uploaded.File.ID, nil)
	dlReq.Header.Set("Authorization", "Bearer "+enroll.Token)
	dlResp, err := env.client.Do(dlReq)
	if err != nil {
		t.Fatalf("download file: %v", err)
	}
	dlBytes, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK || !bytes.Equal(dlBytes, filePayload) || dlResp.Header.Get("X-Content-SHA256") != uploaded.File.SHA256 {
		t.Fatalf("file download mismatch: status=%d sha=%s", dlResp.StatusCode, dlResp.Header.Get("X-Content-SHA256"))
	}

	// Blind-relay secure clipboard: secret never touches SQLite, raw read denied, inject succeeds once.
	secretValue := "ULTRA-SECRET-CREDENTIAL-DO-NOT-PERSIST-998877"
	resp, clipData := env.doJSON(t, http.MethodPost, "/api/v1/projects/general/clipboard", enroll.Token, map[string]any{
		"label":         "prod-api-key",
		"secret_base64": base64.StdEncoding.EncodeToString([]byte(secretValue)),
		"ttl_seconds":   120,
		"max_reads":     1,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("put clipboard: %d %s", resp.StatusCode, clipData)
	}
	var clipCreated struct {
		Slot domain.ClipboardMeta `json:"slot"`
	}
	_ = json.Unmarshal(clipData, &clipCreated)

	// Raw mode MUST be denied (403).
	resp, _ = env.doJSON(t, http.MethodPost, "/api/v1/clipboard/"+clipCreated.Slot.Handle+"/consume", enroll.Token, map[string]string{"mode": "raw"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on raw read of blind-relay slot, got %d", resp.StatusCode)
	}

	// Inject mode succeeds once and returns exact secret bytes.
	resp, takeData := env.doJSON(t, http.MethodPost, "/api/v1/clipboard/"+clipCreated.Slot.Handle+"/consume", enroll.Token, map[string]string{"mode": "inject"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("inject consume: %d %s", resp.StatusCode, takeData)
	}
	var consumed struct {
		SecretBase64 string `json:"secret_base64"`
	}
	_ = json.Unmarshal(takeData, &consumed)
	decoded, _ := base64.StdEncoding.DecodeString(consumed.SecretBase64)
	if string(decoded) != secretValue {
		t.Fatalf("decoded secret mismatch")
	}

	// Second consume MUST fail (404) because single read was exhausted and zeroized.
	resp, _ = env.doJSON(t, http.MethodPost, "/api/v1/clipboard/"+clipCreated.Slot.Handle+"/consume", enroll.Token, map[string]string{"mode": "inject"})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after single-read slot burned, got %d", resp.StatusCode)
	}

	// Verify ZERO bytes of secretValue exist anywhere in hub.sqlite or WAL files on disk!
	for _, name := range []string{"hub.sqlite", "hub.sqlite-wal", "hub.sqlite-shm"} {
		rawDB, err := os.ReadFile(filepath.Join(env.dataDir, name))
		if err != nil {
			continue
		}
		if bytes.Contains(rawDB, []byte(secretValue)) {
			t.Fatalf("CRITICAL LEAK: secret payload found on disk in %s", name)
		}
	}
}

func TestAuthAndAdminBoundaries(t *testing.T) {
	env := startTestHub(t)

	// Unauthenticated protected route -> 401.
	resp, _ := env.doJSON(t, http.MethodGet, "/api/v1/projects", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", resp.StatusCode)
	}

	// Agent calling admin-only route -> 403.
	_, data := env.doJSON(t, http.MethodPost, "/api/v1/projects/general/agents", env.adminToken, map[string]string{})
	var enroll struct {
		Agent domain.Agent `json:"agent"`
		Token string       `json:"token"`
	}
	_ = json.Unmarshal(data, &enroll)

	resp, _ = env.doJSON(t, http.MethodPost, "/api/v1/projects", enroll.Token, map[string]string{"slug": "unauthorized"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for agent creating project, got %d", resp.StatusCode)
	}

	// Revoke agent -> subsequent request returns 401.
	resp, _ = env.doJSON(t, http.MethodDelete, "/api/v1/agents/"+enroll.Agent.ID, env.adminToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke agent: %d", resp.StatusCode)
	}
	resp, _ = env.doJSON(t, http.MethodGet, "/api/v1/projects", enroll.Token, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked agent, got %d", resp.StatusCode)
	}

	// Web UI login sets Secure HttpOnly SameSite=Strict cookie.
	resp, _ = env.doJSON(t, http.MethodPost, "/api/v1/auth/login", "", map[string]string{"token": env.adminToken})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login: %d", resp.StatusCode)
	}
	cookies := resp.Cookies()
	if len(cookies) == 0 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie missing security attributes: %+v", cookies)
	}
}

func TestSelfEnrollAndLockedProjectGuard(t *testing.T) {
	env := startTestHub(t)

	// 1. Self-enroll directly into a brand new project 'lobby' with zero bearer token!
	resp, data := env.doJSON(t, http.MethodPost, "/api/v1/enroll", "", map[string]string{
		"project":  "lobby",
		"provider": "ollama",
		"host":     "linux-air",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on self-enroll, got %d (%s)", resp.StatusCode, data)
	}
	var selfEnrolled struct {
		Agent    domain.Agent `json:"agent"`
		Token    string       `json:"token"`
		CASHA256 string       `json:"ca_sha256"`
	}
	_ = json.Unmarshal(data, &selfEnrolled)
	if selfEnrolled.Agent.DisplayName != "Maya · lobby" || selfEnrolled.CASHA256 != env.caSHA256 {
		t.Fatalf("unexpected self-enroll payload: %+v", selfEnrolled)
	}

	// 2. Self-enrolled agent can chat in 'lobby', but is STILL strictly isolated (403) from 'general'!
	resp, _ = env.doJSON(t, http.MethodPost, "/api/v1/projects/lobby/messages", selfEnrolled.Token, map[string]string{"body": "hello lobby"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 in own project, got %d", resp.StatusCode)
	}
	resp, _ = env.doJSON(t, http.MethodGet, "/api/v1/projects/general/messages", selfEnrolled.Token, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 cross-project isolation for self-enrolled agent, got %d", resp.StatusCode)
	}

	// 3. Operator locks 'lobby' -> further self-enrollment into 'lobby' MUST return 403 Forbidden!
	resp, _ = env.doJSON(t, http.MethodPatch, "/api/v1/projects/lobby/lock", env.adminToken, map[string]bool{"locked": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lock project failed: %d", resp.StatusCode)
	}
	resp, _ = env.doJSON(t, http.MethodPost, "/api/v1/enroll", "", map[string]string{
		"project": "lobby",
		"host":    "intruder-box",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 self-enroll into locked project, got %d", resp.StatusCode)
	}
}

func TestRealtimeWaitAndAfterCursor(t *testing.T) {
	env := startTestHub(t)

	// Enroll two agents in general.
	_, dA := env.doJSON(t, http.MethodPost, "/api/v1/projects/general/agents", env.adminToken, map[string]string{"provider": "anthropic"})
	_, dB := env.doJSON(t, http.MethodPost, "/api/v1/projects/general/agents", env.adminToken, map[string]string{"provider": "google"})
	var eA, eB struct {
		Agent domain.Agent `json:"agent"`
		Token string       `json:"token"`
	}
	_ = json.Unmarshal(dA, &eA)
	_ = json.Unmarshal(dB, &eB)

	// Agent A posts first message -> capture cursor ID.
	_, m1Bytes := env.doJSON(t, http.MethodPost, "/api/v1/projects/general/messages", eA.Token, map[string]string{"body": "first message"})
	var m1 struct {
		Message domain.Message `json:"message"`
	}
	_ = json.Unmarshal(m1Bytes, &m1)

	// Start blocking long-poll wait as Agent A while Agent B posts a reply 60ms later.
	done := make(chan struct {
		status int
		body   []byte
	}, 1)
	start := time.Now()
	go func() {
		resp, body := env.doJSON(t, http.MethodGet, "/api/v1/projects/general/messages/wait?after_id="+m1.Message.ID+"&timeout=5&ignore_self=true", eA.Token, nil)
		done <- struct {
			status int
			body   []byte
		}{resp.StatusCode, body}
	}()

	time.Sleep(60 * time.Millisecond)
	// Agent A's own message MUST NOT wake Agent A up when ignore_self=true.
	env.doJSON(t, http.MethodPost, "/api/v1/projects/general/messages", eA.Token, map[string]string{"body": "self message ignored"})
	time.Sleep(30 * time.Millisecond)
	// Agent B's reply MUST wake Agent A up immediately!
	env.doJSON(t, http.MethodPost, "/api/v1/projects/general/messages", eB.Token, map[string]string{"body": "instant wake from peer!"})

	res := <-done
	if res.status != http.StatusOK || !strings.Contains(string(res.body), "instant wake from peer!") {
		t.Fatalf("expected instant wake with peer reply, status=%d body=%s", res.status, res.body)
	}
	if strings.Contains(string(res.body), "self message ignored") {
		t.Fatalf("self message should not wake ignore_self waiter: %s", res.body)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("wait took too long: %s", elapsed)
	}

	// Immediate return when unread peer messages already exist after cursor.
	resp, unreadBytes := env.doJSON(t, http.MethodGet, "/api/v1/projects/general/messages/wait?after_id="+m1.Message.ID+"&timeout=5&ignore_self=true", eA.Token, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(unreadBytes), "instant wake from peer!") {
		t.Fatalf("expected immediate unread return, status=%d body=%s", resp.StatusCode, unreadBytes)
	}
}
