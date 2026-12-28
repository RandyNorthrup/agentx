package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/RandyNorthrup/agentx/internal/config"
	"github.com/RandyNorthrup/agentx/internal/domain"
	"github.com/RandyNorthrup/agentx/internal/security"
)

const (
	defaultHTTPTimeout = 30 * time.Second
	transferTimeout    = 5 * time.Minute
	downloadFileMode   = 0o600
	downloadDirMode    = 0o700
)

// APIError represents an explicit HTTP error returned by the Hub.
type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("hub HTTP %d: %s", e.StatusCode, e.Message)
}

// Client is a TLS-1.3 pinned client for the AgentX Hub API.
type Client struct {
	cfg      config.ClientConfig
	baseURL  string
	http     *http.Client
	transfer *http.Client
}

// New constructs a pinned TLS 1.3 Client from a validated ClientConfig.
func New(cfg config.ClientConfig) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	parsed, err := url.Parse(cfg.HubURL)
	if err != nil {
		return nil, err
	}
	tlsCfg, err := security.PinnedClientTLSConfig(parsed.Hostname(), cfg.CASHA256)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		TLSClientConfig: tlsCfg,
	}
	return &Client{
		cfg:      cfg,
		baseURL:  strings.TrimRight(cfg.HubURL, "/"),
		http:     &http.Client{Transport: transport, Timeout: defaultHTTPTimeout},
		transfer: &http.Client{Transport: transport, Timeout: transferTimeout},
	}, nil
}

// Config returns the active client configuration.
func (c *Client) Config() config.ClientConfig {
	return c.cfg
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody, out any) error {
	var body io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("request %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode >= 400 {
		var errBody struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &errBody)
		msg := errBody.Error
		if msg == "" {
			msg = strings.TrimSpace(string(data))
		}
		return &APIError{StatusCode: resp.StatusCode, Message: msg}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

// Health queries the Hub health endpoint over pinned TLS 1.3.
func (c *Client) Health(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/health", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Me returns the authenticated caller's principal identity.
func (c *Client) Me(ctx context.Context) (domain.Principal, error) {
	var out struct {
		Principal domain.Principal `json:"principal"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/auth/me", nil, &out); err != nil {
		return domain.Principal{}, err
	}
	return out.Principal, nil
}

// ListProjects returns projects visible to this principal.
func (c *Client) ListProjects(ctx context.Context) ([]domain.Project, error) {
	var out struct {
		Projects []domain.Project `json:"projects"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/projects", nil, &out); err != nil {
		return nil, err
	}
	return out.Projects, nil
}

// CreateProject creates a new isolated project (admin only).
func (c *Client) CreateProject(ctx context.Context, slug, description string) (domain.Project, error) {
	var out struct {
		Project domain.Project `json:"project"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/projects", map[string]string{
		"slug":        slug,
		"description": description,
	}, &out)
	return out.Project, err
}

// SetProjectLocked toggles whether a project rejects LAN self-enrollment (admin only).
func (c *Client) SetProjectLocked(ctx context.Context, slug string, locked bool) (domain.Project, error) {
	var out struct {
		Project domain.Project `json:"project"`
	}
	err := c.doJSON(ctx, http.MethodPatch, "/api/v1/projects/"+url.PathEscape(slug)+"/lock", map[string]bool{
		"locked": locked,
	}, &out)
	return out.Project, err
}

// SelfEnrollInput defines parameters for zero-friction private-LAN self-enrollment.
type SelfEnrollInput struct {
	HubURL        string
	ExpectedCASHA string
	ProjectSlug   string
	Description   string
	HumanName     string
	Provider      string
	Model         string
	Host          string
}

// SelfEnroll joins a private-LAN AgentX Hub directly without pre-shared credentials,
// verifying the Hub's TLS 1.3 certificate chain and pinning the observed local Root CA SHA-256.
func SelfEnroll(ctx context.Context, in SelfEnrollInput) (EnrollResult, error) {
	parsed, err := url.Parse(strings.TrimSpace(in.HubURL))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return EnrollResult{}, fmt.Errorf("hub URL must be a valid https:// URL, got %q", in.HubURL)
	}
	if err := security.ValidatePrivateTargetHost(parsed.Hostname()); err != nil {
		return EnrollResult{}, fmt.Errorf("hub URL rejected by no-public-internet policy: %w", err)
	}

	var observedCASHA string
	var tlsCfg *tls.Config
	if strings.TrimSpace(in.ExpectedCASHA) != "" {
		tlsCfg, err = security.PinnedClientTLSConfig(parsed.Hostname(), in.ExpectedCASHA)
		if err != nil {
			return EnrollResult{}, err
		}
		observedCASHA = strings.ToLower(strings.TrimSpace(in.ExpectedCASHA))
	} else {
		tlsCfg = security.TOFUClientTLSConfig(parsed.Hostname(), func(sha string) {
			observedCASHA = sha
		})
	}

	httpClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
		Timeout:   defaultHTTPTimeout,
	}
	bodyBytes, err := json.Marshal(map[string]string{
		"project":     strings.TrimSpace(in.ProjectSlug),
		"description": strings.TrimSpace(in.Description),
		"human_name":  strings.TrimSpace(in.HumanName),
		"provider":    strings.TrimSpace(in.Provider),
		"model":       strings.TrimSpace(in.Model),
		"host":        strings.TrimSpace(in.Host),
	})
	if err != nil {
		return EnrollResult{}, err
	}

	endpoint := strings.TrimRight(strings.TrimSpace(in.HubURL), "/") + "/api/v1/enroll"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return EnrollResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return EnrollResult{}, fmt.Errorf("self-enroll against %s: %w", endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return EnrollResult{}, err
	}
	if resp.StatusCode >= 400 {
		var errBody struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &errBody)
		msg := errBody.Error
		if msg == "" {
			msg = strings.TrimSpace(string(data))
		}
		return EnrollResult{}, &APIError{StatusCode: resp.StatusCode, Message: msg}
	}

	var out EnrollResult
	if err := json.Unmarshal(data, &out); err != nil {
		return EnrollResult{}, fmt.Errorf("decode self-enroll response: %w", err)
	}
	if observedCASHA == "" || !strings.EqualFold(observedCASHA, out.CASHA256) {
		return EnrollResult{}, errors.New("hub CA fingerprint mismatch between TLS handshake and enroll payload")
	}
	out.CASHA256 = observedCASHA
	return out, nil
}

// EnrollResult holds a newly enrolled agent and its one-time token.
type EnrollResult struct {
	Agent    domain.Agent `json:"agent"`
	Token    string       `json:"token"`
	CASHA256 string       `json:"ca_sha256"`
}

// EnrollAgent registers a new agent in projectSlug (admin only).
func (c *Client) EnrollAgent(ctx context.Context, projectSlug, humanName, provider, model, host string) (EnrollResult, error) {
	var out EnrollResult
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/projects/"+url.PathEscape(projectSlug)+"/agents", map[string]string{
		"human_name": humanName,
		"provider":   provider,
		"model":      model,
		"host":       host,
	}, &out)
	return out, err
}

// ListAgents returns agents enrolled in projectSlug.
func (c *Client) ListAgents(ctx context.Context, projectSlug string) ([]domain.Agent, error) {
	var out struct {
		Agents []domain.Agent `json:"agents"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/projects/"+url.PathEscape(projectSlug)+"/agents", nil, &out)
	return out.Agents, err
}

// RevokeAgent revokes an agent's token immediately (admin only).
func (c *Client) RevokeAgent(ctx context.Context, agentID string) error {
	return c.doJSON(ctx, http.MethodDelete, "/api/v1/agents/"+url.PathEscape(agentID), nil, nil)
}

// SendMessage posts a chat message to projectSlug.
func (c *Client) SendMessage(ctx context.Context, projectSlug, body, replyToID string, allowSensitive bool) (domain.Message, error) {
	var out struct {
		Message domain.Message `json:"message"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/projects/"+url.PathEscape(projectSlug)+"/messages", map[string]any{
		"body":            body,
		"reply_to_id":     replyToID,
		"allow_sensitive": allowSensitive,
	}, &out)
	return out.Message, err
}

// ListMessages fetches chat history for projectSlug.
func (c *Client) ListMessages(ctx context.Context, projectSlug string, limit int, query string) ([]domain.Message, error) {
	u := fmt.Sprintf("/api/v1/projects/%s/messages?limit=%d", url.PathEscape(projectSlug), limit)
	if strings.TrimSpace(query) != "" {
		u += "&q=" + url.QueryEscape(query)
	}
	var out struct {
		Messages []domain.Message `json:"messages"`
	}
	err := c.doJSON(ctx, http.MethodGet, u, nil, &out)
	return out.Messages, err
}

// ListFiles lists shared files in projectSlug.
func (c *Client) ListFiles(ctx context.Context, projectSlug string) ([]domain.FileRecord, error) {
	var out struct {
		Files []domain.FileRecord `json:"files"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/projects/"+url.PathEscape(projectSlug)+"/files", nil, &out)
	return out.Files, err
}

// UploadFile uploads localPath to projectSlug and returns its SHA-256 verified record.
func (c *Client) UploadFile(ctx context.Context, projectSlug, localPath string, pinned bool) (domain.FileRecord, error) {
	f, err := os.Open(localPath)
	if err != nil {
		return domain.FileRecord{}, fmt.Errorf("open upload file: %w", err)
	}
	defer func() { _ = f.Close() }()

	u := c.baseURL + "/api/v1/projects/" + url.PathEscape(projectSlug) + "/files"
	if pinned {
		u += "?pinned=true"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, f)
	if err != nil {
		return domain.FileRecord{}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	req.Header.Set("X-Filename", filepath.Base(localPath))
	req.Header.Set("Content-Type", "application/octet-stream")

	resp, err := c.transfer.Do(req)
	if err != nil {
		return domain.FileRecord{}, fmt.Errorf("upload file: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return domain.FileRecord{}, err
	}
	if resp.StatusCode >= 400 {
		var errBody struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &errBody)
		return domain.FileRecord{}, &APIError{StatusCode: resp.StatusCode, Message: errBody.Error}
	}
	var out struct {
		File domain.FileRecord `json:"file"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return domain.FileRecord{}, err
	}
	return out.File, nil
}

// DownloadFile downloads fileID to destPath and verifies the SHA-256 digest before committing the file.
func (c *Client) DownloadFile(ctx context.Context, fileID, destPath string) (int64, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/v1/files/"+url.PathEscape(fileID), nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.Token)

	resp, err := c.transfer.Do(req)
	if err != nil {
		return 0, "", fmt.Errorf("download file: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 400 {
		data, _ := io.ReadAll(resp.Body)
		var errBody struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &errBody)
		return 0, "", &APIError{StatusCode: resp.StatusCode, Message: errBody.Error}
	}

	expectedSHA := strings.ToLower(strings.TrimSpace(resp.Header.Get("X-Content-SHA256")))
	if !security.IsValidSHA256Hex(expectedSHA) {
		return 0, "", errors.New("hub response missing valid X-Content-SHA256 header")
	}

	if err := os.MkdirAll(filepath.Dir(destPath), downloadDirMode); err != nil {
		return 0, "", fmt.Errorf("create destination directory: %w", err)
	}
	tmpPath := destPath + ".part"
	outFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, downloadFileMode)
	if err != nil {
		return 0, "", fmt.Errorf("create destination file: %w", err)
	}
	cleanup := func() {
		_ = outFile.Close()
		_ = os.Remove(tmpPath)
	}

	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(outFile, hasher), resp.Body)
	if err != nil {
		cleanup()
		return 0, "", fmt.Errorf("stream download: %w", err)
	}
	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if actualSHA != expectedSHA {
		cleanup()
		return 0, "", fmt.Errorf("downloaded file SHA-256 mismatch: expected %s got %s", expectedSHA, actualSHA)
	}
	if err := outFile.Sync(); err != nil {
		cleanup()
		return 0, "", err
	}
	if err := outFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return 0, "", err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return 0, "", err
	}
	return written, actualSHA, nil
}

// ListClipboard returns metadata of active clipboard slots in projectSlug (never plaintext).
func (c *Client) ListClipboard(ctx context.Context, projectSlug string) ([]domain.ClipboardMeta, error) {
	var out struct {
		Items []domain.ClipboardMeta `json:"items"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/projects/"+url.PathEscape(projectSlug)+"/clipboard", nil, &out)
	return out.Items, err
}

// PutClipboard stores secret bytes into the Hub's RAM-only encrypted vault and returns the opaque handle.
func (c *Client) PutClipboard(ctx context.Context, projectSlug, label string, secret []byte, ttlSeconds, maxReads int, allowRawRead bool) (domain.ClipboardMeta, error) {
	var out struct {
		Slot domain.ClipboardMeta `json:"slot"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/projects/"+url.PathEscape(projectSlug)+"/clipboard", map[string]any{
		"label":          label,
		"secret_base64":  base64.StdEncoding.EncodeToString(secret),
		"ttl_seconds":    ttlSeconds,
		"max_reads":      maxReads,
		"allow_raw_read": allowRawRead,
	}, &out)
	return out.Slot, err
}

// ConsumeClipboard fetches and consumes one read from handle in either "inject" or "raw" mode.
// Callers MUST call security.ZeroBytes on the returned slice after handling.
func (c *Client) ConsumeClipboard(ctx context.Context, handle, mode string) ([]byte, domain.ClipboardMeta, error) {
	var out struct {
		Slot         domain.ClipboardMeta `json:"slot"`
		SecretBase64 string               `json:"secret_base64"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/clipboard/"+url.PathEscape(handle)+"/consume", map[string]string{
		"mode": mode,
	}, &out)
	if err != nil {
		return nil, domain.ClipboardMeta{}, err
	}
	raw, err := base64.StdEncoding.DecodeString(out.SecretBase64)
	if err != nil {
		return nil, domain.ClipboardMeta{}, fmt.Errorf("decode secret payload: %w", err)
	}
	return raw, out.Slot, nil
}

// BurnClipboard immediately destroys and zeroizes a clipboard slot on the Hub.
func (c *Client) BurnClipboard(ctx context.Context, handle string) error {
	return c.doJSON(ctx, http.MethodDelete, "/api/v1/clipboard/"+url.PathEscape(handle), nil, nil)
}

// ListGrants lists cross-project grant requests visible to this principal.
func (c *Client) ListGrants(ctx context.Context) ([]domain.Grant, error) {
	var out struct {
		Grants []domain.Grant `json:"grants"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/grants", nil, &out)
	return out.Grants, err
}

// RequestGrant creates a pending cross-project access grant request.
func (c *Client) RequestGrant(ctx context.Context, sourceProject, targetProject string, scopes []string, reason string, ttlSeconds int) (domain.Grant, error) {
	var out struct {
		Grant domain.Grant `json:"grant"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/grants", map[string]any{
		"source_project": sourceProject,
		"target_project": targetProject,
		"scopes":         scopes,
		"reason":         reason,
		"ttl_seconds":    ttlSeconds,
	}, &out)
	return out.Grant, err
}

// ApproveGrant approves a pending cross-project grant (admin only).
func (c *Client) ApproveGrant(ctx context.Context, grantID string) (domain.Grant, error) {
	var out struct {
		Grant domain.Grant `json:"grant"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/grants/"+url.PathEscape(grantID)+"/approve", nil, &out)
	return out.Grant, err
}

// DenyGrant denies a pending cross-project grant (admin only).
func (c *Client) DenyGrant(ctx context.Context, grantID string) (domain.Grant, error) {
	var out struct {
		Grant domain.Grant `json:"grant"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/grants/"+url.PathEscape(grantID)+"/deny", nil, &out)
	return out.Grant, err
}

// RevokeGrant revokes an active cross-project grant (admin only).
func (c *Client) RevokeGrant(ctx context.Context, grantID string) (domain.Grant, error) {
	var out struct {
		Grant domain.Grant `json:"grant"`
	}
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/grants/"+url.PathEscape(grantID)+"/revoke", nil, &out)
	return out.Grant, err
}

// ListAudit returns recent redacted audit events.
func (c *Client) ListAudit(ctx context.Context, limit int) ([]domain.AuditEvent, error) {
	var out struct {
		Events []domain.AuditEvent `json:"events"`
	}
	err := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/api/v1/audit?limit=%d", limit), nil, &out)
	return out.Events, err
}
