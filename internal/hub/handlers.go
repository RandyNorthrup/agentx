package hub

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/RandyNorthrup/agentx/internal/clipboard"
	"github.com/RandyNorthrup/agentx/internal/domain"
	"github.com/RandyNorthrup/agentx/internal/files"
	"github.com/RandyNorthrup/agentx/internal/security"
	"github.com/RandyNorthrup/agentx/internal/store"
)

const (
	maxJSONBodyBytes     = 2 * 1024 * 1024
	multipartMemoryLimit = 8 * 1024 * 1024
	hoursPerDay          = 24
	defaultWaitSeconds   = 60
	maxHTTPWaitSeconds   = 300
)

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func (s *Server) authenticateRequest(w http.ResponseWriter, r *http.Request) (domain.Principal, bool) {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		token := strings.TrimSpace(authHeader[len("bearer "):])
		p, err := s.store.AuthenticateToken(r.Context(), token)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid or revoked bearer token")
			return domain.Principal{}, false
		}
		return p, true
	}

	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		s.sessionMu.RLock()
		entry, ok := s.sessions[cookie.Value]
		s.sessionMu.RUnlock()
		if ok && s.now().Before(entry.expiresAt) {
			return entry.principal, true
		}
	}

	writeError(w, http.StatusUnauthorized, "authentication required")
	return domain.Principal{}, false
}

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) (domain.Principal, bool) {
	p, ok := s.authenticateRequest(w, r)
	if !ok {
		return domain.Principal{}, false
	}
	if p.Role != domain.RoleAdmin {
		s.recordAudit(r, p, "admin_access", p.ProjectID, r.URL.Path, "denied", "admin role required")
		writeError(w, http.StatusForbidden, "operator admin privileges required")
		return domain.Principal{}, false
	}
	return p, true
}

func (s *Server) canAccessProject(ctx context.Context, principal domain.Principal, projectID, action string) bool {
	if principal.Role == domain.RoleAdmin {
		return true
	}
	if principal.ProjectID == projectID {
		return true
	}
	granted, err := s.store.HasActiveGrant(ctx, principal.ProjectID, projectID, action, s.now())
	return err == nil && granted
}

func (s *Server) requireProjectAccess(w http.ResponseWriter, r *http.Request, principal domain.Principal, projectID, action string) bool {
	if !s.canAccessProject(r.Context(), principal, projectID, action) {
		s.recordAudit(r, principal, action, projectID, "", "denied", "cross-project isolation boundary")
		writeError(w, http.StatusForbidden, "project isolation boundary: cross-project access requires an approved grant")
		return false
	}
	return true
}

func (s *Server) recordAudit(r *http.Request, p domain.Principal, action, projectID, targetID, outcome, detail string) {
	remoteIP := ""
	if ip, err := security.ExtractRemoteIP(r.RemoteAddr); err == nil {
		remoteIP = ip.String()
	}
	_ = s.store.AppendAudit(r.Context(), domain.AuditEvent{
		ActorID:      p.AgentID,
		ActorDisplay: p.DisplayName,
		Action:       action,
		ProjectID:    projectID,
		TargetID:     targetID,
		Outcome:      outcome,
		Detail:       detail,
		RemoteIP:     remoteIP,
		CreatedAt:    s.now(),
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	projects, err := s.store.ListProjects(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store health check failed")
		return
	}
	daysRemaining := int(time.Until(s.pki.LeafExpiry).Hours() / hoursPerDay)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":            "ok",
		"version":           domain.Version,
		"uptime_seconds":    int64(time.Since(s.startedAt).Seconds()),
		"projects_count":    len(projects),
		"active_ws_clients": s.broker.ActiveCount(),
		"ca_sha256":         s.pki.CASHA256,
		"cert_expires_at":   s.pki.LeafExpiry.Format(time.RFC3339),
		"cert_expiry_warn":  daysRemaining <= domain.CertExpiryWarningDays,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid login request")
		return
	}
	principal, err := s.store.AuthenticateToken(r.Context(), body.Token)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid token")
		return
	}
	sessionID, _, err := security.GenerateToken("agx_sid_")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	expiresAt := s.now().Add(sessionTTL)
	s.sessionMu.Lock()
	s.sessions[sessionID] = sessionEntry{principal: principal, expiresAt: expiresAt}
	s.sessionMu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sessionID,
		Path:     "/",
		Expires:  expiresAt,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
	s.recordAudit(r, principal, "auth.login", principal.ProjectID, principal.AgentID, "ok", "web session established")
	writeJSON(w, http.StatusOK, map[string]any{
		"principal": principal,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		s.sessionMu.Lock()
		delete(s.sessions, cookie.Value)
		s.sessionMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authenticateRequest(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"principal": principal})
}

func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authenticateRequest(w, r)
	if !ok {
		return
	}
	all, err := s.store.ListProjects(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list projects failed")
		return
	}
	if principal.Role == domain.RoleAdmin {
		writeJSON(w, http.StatusOK, map[string]any{"projects": all})
		return
	}
	visible := make([]domain.Project, 0, 1)
	for _, proj := range all {
		if proj.ID == principal.ProjectID ||
			s.canAccessProject(r.Context(), principal, proj.ID, domain.ScopeChatRead) ||
			s.canAccessProject(r.Context(), principal, proj.ID, domain.ScopeFileRead) ||
			s.canAccessProject(r.Context(), principal, proj.ID, domain.ScopeClipRead) {
			visible = append(visible, proj)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"projects": visible})
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var body struct {
		Slug        string `json:"slug"`
		Description string `json:"description"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid project payload")
		return
	}
	proj, err := s.store.CreateProject(r.Context(), body.Slug, body.Description)
	if err != nil {
		if errors.Is(err, store.ErrAlreadyExist) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAudit(r, admin, "project.create", proj.ID, proj.Slug, "ok", "")
	writeJSON(w, http.StatusCreated, map[string]any{"project": proj})
}

func (s *Server) handleLockProject(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var body struct {
		Locked bool `json:"locked"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid lock payload")
		return
	}
	proj, err := s.store.SetProjectLocked(r.Context(), r.PathValue("slug"), body.Locked)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "project not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "update project lock failed")
		return
	}
	s.recordAudit(r, admin, "project.lock", proj.ID, proj.Slug, "ok", fmt.Sprintf("locked=%v", proj.Locked))
	writeJSON(w, http.StatusOK, map[string]any{"project": proj})
}

// handleSelfEnroll allows any agent on the private LAN (already gated by RequirePrivateNetwork)
// to self-enroll into an unlocked project (or create a new project) and receive its scoped token
// and Hub CA fingerprint without manual operator copying.
func (s *Server) handleSelfEnroll(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Project     string `json:"project"`
		Description string `json:"description"`
		HumanName   string `json:"human_name"`
		Provider    string `json:"provider"`
		Model       string `json:"model"`
		Host        string `json:"host"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid self-enrollment payload")
		return
	}
	slug := strings.ToLower(strings.TrimSpace(body.Project))
	if slug == "" {
		slug = defaultProjectSlug
	}
	if err := domain.ValidateSlug(slug); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	proj, err := s.store.GetProjectBySlug(r.Context(), slug)
	if errors.Is(err, store.ErrNotFound) {
		desc := strings.TrimSpace(body.Description)
		if desc == "" {
			desc = "Self-enrolled local workspace"
		}
		proj, err = s.store.CreateProject(r.Context(), slug, desc)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "lookup project failed")
		return
	}

	if proj.Locked {
		s.recordAudit(r, domain.Principal{AgentID: "self-enroll", DisplayName: "LAN Self-Enroll"}, "agent.self_enroll", proj.ID, proj.Slug, "denied", "project is locked")
		writeError(w, http.StatusForbidden, "project is locked; operator admin enrollment required")
		return
	}

	hostLabel := strings.TrimSpace(body.Host)
	if hostLabel == "" {
		if ip, ipErr := security.ExtractRemoteIP(r.RemoteAddr); ipErr == nil {
			hostLabel = ip.String()
		}
	}
	agent, token, err := s.store.CreateAgent(r.Context(), proj.Slug, body.HumanName, body.Provider, body.Model, hostLabel)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.recordAudit(r, domain.Principal{
		Role:        domain.RoleAgent,
		AgentID:     agent.ID,
		ProjectID:   agent.ProjectID,
		ProjectSlug: agent.ProjectSlug,
		DisplayName: agent.DisplayName,
		Handle:      agent.Handle,
	}, "agent.self_enroll", agent.ProjectID, agent.ID, "ok", fmt.Sprintf("host=%s provider=%s", agent.Host, agent.Provider))

	s.broker.Publish(Event{
		Type:        "agent.enrolled",
		ProjectID:   agent.ProjectID,
		ProjectSlug: agent.ProjectSlug,
		Payload:     agent,
	}, func(p domain.Principal) bool {
		return s.canAccessProject(context.Background(), p, agent.ProjectID, domain.ScopeChatRead)
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"agent":     agent,
		"token":     token,
		"ca_sha256": s.pki.CASHA256,
		"project":   proj,
	})
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authenticateRequest(w, r)
	if !ok {
		return
	}
	proj, err := s.store.GetProjectBySlug(r.Context(), r.PathValue("slug"))
	if err != nil {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	if !s.requireProjectAccess(w, r, principal, proj.ID, domain.ScopeChatRead) {
		return
	}
	agents, err := s.store.ListAgents(r.Context(), proj.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list agents failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": agents})
}

func (s *Server) handleCreateAgent(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	slug := r.PathValue("slug")
	var body struct {
		HumanName string `json:"human_name"`
		Provider  string `json:"provider"`
		Model     string `json:"model"`
		Host      string `json:"host"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid agent enrollment payload")
		return
	}
	agent, token, err := s.store.CreateAgent(r.Context(), slug, body.HumanName, body.Provider, body.Model, body.Host)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "project not found")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAudit(r, admin, "agent.enroll", agent.ProjectID, agent.ID, "ok", agent.DisplayName)
	s.broker.Publish(Event{
		Type:        "agent.enrolled",
		ProjectID:   agent.ProjectID,
		ProjectSlug: agent.ProjectSlug,
		Payload:     agent,
	}, func(p domain.Principal) bool {
		return s.canAccessProject(context.Background(), p, agent.ProjectID, domain.ScopeChatRead)
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"agent":     agent,
		"token":     token,
		"ca_sha256": s.pki.CASHA256,
	})
}

func (s *Server) handleRevokeAgent(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	agentID := r.PathValue("id")
	if err := s.store.RevokeAgent(r.Context(), agentID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "agent not found or already revoked")
			return
		}
		writeError(w, http.StatusInternalServerError, "revoke agent failed")
		return
	}
	s.recordAudit(r, admin, "agent.revoke", "", agentID, "ok", "")
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "agent_id": agentID})
}

func (s *Server) handleListMessages(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authenticateRequest(w, r)
	if !ok {
		return
	}
	proj, err := s.store.GetProjectBySlug(r.Context(), r.PathValue("slug"))
	if err != nil {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	if !s.requireProjectAccess(w, r, principal, proj.ID, domain.ScopeChatRead) {
		return
	}
	limit := domain.DefaultMessageLimit
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			limit = parsed
		}
	}
	afterID := strings.TrimSpace(r.URL.Query().Get("after_id"))
	ignoreSelf := r.URL.Query().Get("ignore_self") == "true"
	if afterID != "" {
		excludeID := ""
		if ignoreSelf {
			excludeID = principal.AgentID
		}
		msgs, err := s.store.ListMessagesAfter(r.Context(), proj.ID, afterID, limit, excludeID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "list messages after cursor failed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"messages": msgs})
		return
	}
	msgs, err := s.store.ListMessages(r.Context(), proj.ID, limit, r.URL.Query().Get("q"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list messages failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"messages": msgs})
}

func (s *Server) handleWaitMessages(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authenticateRequest(w, r)
	if !ok {
		return
	}
	proj, err := s.store.GetProjectBySlug(r.Context(), r.PathValue("slug"))
	if err != nil {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	if !s.requireProjectAccess(w, r, principal, proj.ID, domain.ScopeChatRead) {
		return
	}

	timeoutSec := defaultWaitSeconds
	if raw := r.URL.Query().Get("timeout"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			timeoutSec = parsed
		}
	}
	if timeoutSec > maxHTTPWaitSeconds {
		timeoutSec = maxHTTPWaitSeconds
	}
	afterID := strings.TrimSpace(r.URL.Query().Get("after_id"))
	ignoreSelf := r.URL.Query().Get("ignore_self") != "false"
	excludeID := ""
	if ignoreSelf {
		excludeID = principal.AgentID
	}

	// Subscribe BEFORE checking DB so no message arriving mid-query can be missed.
	eventsCh, unsubscribe := s.broker.Subscribe(principal)
	defer unsubscribe()

	if afterID != "" {
		existing, err := s.store.ListMessagesAfter(r.Context(), proj.ID, afterID, domain.DefaultMessageLimit, excludeID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "query unread messages failed")
			return
		}
		if len(existing) > 0 {
			writeJSON(w, http.StatusOK, map[string]any{"messages": existing, "timed_out": false})
			return
		}
	}

	timer := time.NewTimer(time.Duration(timeoutSec) * time.Second)
	defer timer.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-timer.C:
			writeJSON(w, http.StatusOK, map[string]any{"messages": []domain.Message{}, "timed_out": true})
			return
		case ev, open := <-eventsCh:
			if !open {
				writeJSON(w, http.StatusOK, map[string]any{"messages": []domain.Message{}, "timed_out": true})
				return
			}
			if ev.Type != "message.created" || ev.ProjectID != proj.ID {
				continue
			}
			msg, ok := ev.Payload.(domain.Message)
			if !ok {
				continue
			}
			if ignoreSelf && msg.SenderAgentID == principal.AgentID {
				continue
			}
			writeJSON(w, http.StatusOK, map[string]any{"messages": []domain.Message{msg}, "timed_out": false})
			return
		}
	}
}

func (s *Server) handleSendMessage(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authenticateRequest(w, r)
	if !ok {
		return
	}
	proj, err := s.store.GetProjectBySlug(r.Context(), r.PathValue("slug"))
	if err != nil {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	if !s.requireProjectAccess(w, r, principal, proj.ID, domain.ScopeChatWrite) {
		return
	}

	var body struct {
		Body           string `json:"body"`
		ReplyToID      string `json:"reply_to_id"`
		AllowSensitive bool   `json:"allow_sensitive"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid message payload")
		return
	}
	trimmed := strings.TrimSpace(body.Body)
	if trimmed == "" || len(trimmed) > domain.MaxMessageBytes {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("message body must be 1..%d bytes", domain.MaxMessageBytes))
		return
	}
	if s.cfg.BlockSecretLiterals && !body.AllowSensitive {
		if kind, found := security.DetectSecretLiteral(trimmed); found {
			s.recordAudit(r, principal, "chat.secret_blocked", proj.ID, "", "blocked", kind)
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{
				"error": fmt.Sprintf("possible raw credential detected (%s); use the blind-relay secure clipboard (clip_put) and share only the clip:<id> handle", kind),
				"kind":  kind,
			})
			return
		}
	}

	msg, err := s.store.CreateMessage(r.Context(), domain.Message{
		ProjectID:         proj.ID,
		ProjectSlug:       proj.Slug,
		SenderAgentID:     principal.AgentID,
		SenderDisplayName: principal.DisplayName,
		SenderHandle:      principal.Handle,
		Body:              trimmed,
		ReplyToID:         strings.TrimSpace(body.ReplyToID),
		CreatedAt:         s.now(),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store message failed")
		return
	}

	s.broker.Publish(Event{
		Type:        "message.created",
		ProjectID:   proj.ID,
		ProjectSlug: proj.Slug,
		Payload:     msg,
	}, func(p domain.Principal) bool {
		return s.canAccessProject(context.Background(), p, proj.ID, domain.ScopeChatRead)
	})
	writeJSON(w, http.StatusCreated, map[string]any{"message": msg})
}

func (s *Server) handlePurgeMessages(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	proj, err := s.store.GetProjectBySlug(r.Context(), r.PathValue("slug"))
	if err != nil {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	deleted, err := s.store.PurgeMessages(r.Context(), proj.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "purge messages failed")
		return
	}
	s.recordAudit(r, admin, "chat.purge", proj.ID, proj.Slug, "ok", fmt.Sprintf("deleted=%d", deleted))
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
}

func (s *Server) handleListFiles(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authenticateRequest(w, r)
	if !ok {
		return
	}
	proj, err := s.store.GetProjectBySlug(r.Context(), r.PathValue("slug"))
	if err != nil {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	if !s.requireProjectAccess(w, r, principal, proj.ID, domain.ScopeFileRead) {
		return
	}
	items, err := s.store.ListFiles(r.Context(), proj.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list files failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": items})
}

func (s *Server) handleUploadFile(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authenticateRequest(w, r)
	if !ok {
		return
	}
	proj, err := s.store.GetProjectBySlug(r.Context(), r.PathValue("slug"))
	if err != nil {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	if !s.requireProjectAccess(w, r, principal, proj.ID, domain.ScopeFileWrite) {
		return
	}

	var reader io.Reader
	var rawFilename string
	contentType := "application/octet-stream"
	pinned := r.URL.Query().Get("pinned") == "true"

	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, s.cfg.FileMaxBytes+multipartMemoryLimit)
		if err := r.ParseMultipartForm(multipartMemoryLimit); err != nil {
			writeError(w, http.StatusRequestEntityTooLarge, "multipart upload exceeds size limit or is malformed")
			return
		}
		filePart, header, err := r.FormFile("file")
		if err != nil {
			writeError(w, http.StatusBadRequest, "missing multipart 'file' field")
			return
		}
		defer func() { _ = filePart.Close() }()
		reader = filePart
		rawFilename = header.Filename
		if hct := header.Header.Get("Content-Type"); hct != "" {
			contentType = hct
		}
		if r.FormValue("pinned") == "true" {
			pinned = true
		}
	} else {
		rawFilename = r.Header.Get("X-Filename")
		if ct != "" {
			contentType = ct
		}
		reader = r.Body
	}

	safeName, err := domain.SanitizeFilename(rawFilename)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	fileID, err := security.GenerateUUID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "generate file id failed")
		return
	}
	sizeBytes, shaHex, err := s.files.Save(fileID, reader, s.cfg.FileMaxBytes)
	if err != nil {
		if errors.Is(err, files.ErrTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "save file failed")
		return
	}

	now := s.now()
	var exp *time.Time
	if !pinned {
		t := now.AddDate(0, 0, s.cfg.FileRetentionDays)
		exp = &t
	}
	rec := domain.FileRecord{
		ID:                  fileID,
		ProjectID:           proj.ID,
		ProjectSlug:         proj.Slug,
		UploaderAgentID:     principal.AgentID,
		UploaderDisplayName: principal.DisplayName,
		OriginalName:        safeName,
		ContentType:         contentType,
		SizeBytes:           sizeBytes,
		SHA256:              shaHex,
		Pinned:              pinned,
		CreatedAt:           now,
		ExpiresAt:           exp,
	}
	if err := s.store.CreateFile(r.Context(), rec); err != nil {
		_ = s.files.Remove(fileID)
		writeError(w, http.StatusInternalServerError, "store file metadata failed")
		return
	}

	s.recordAudit(r, principal, "file.upload", proj.ID, fileID, "ok", fmt.Sprintf("%s (%d bytes)", safeName, sizeBytes))
	s.broker.Publish(Event{
		Type:        "file.uploaded",
		ProjectID:   proj.ID,
		ProjectSlug: proj.Slug,
		Payload:     rec,
	}, func(p domain.Principal) bool {
		return s.canAccessProject(context.Background(), p, proj.ID, domain.ScopeFileRead)
	})
	writeJSON(w, http.StatusCreated, map[string]any{"file": rec})
}

func (s *Server) handleDownloadFile(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authenticateRequest(w, r)
	if !ok {
		return
	}
	rec, err := s.store.GetFile(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "file not found")
		return
	}
	if !s.requireProjectAccess(w, r, principal, rec.ProjectID, domain.ScopeFileRead) {
		return
	}
	f, err := s.files.OpenVerified(rec.ID, rec.SHA256)
	if err != nil {
		if errors.Is(err, files.ErrIntegrityMismatch) {
			s.recordAudit(r, principal, "file.integrity_fail", rec.ProjectID, rec.ID, "error", "sha256 mismatch")
			writeError(w, http.StatusInternalServerError, "stored file failed SHA-256 integrity verification")
			return
		}
		writeError(w, http.StatusNotFound, "file blob unavailable")
		return
	}
	defer func() { _ = f.Close() }()

	w.Header().Set("Content-Type", rec.ContentType)
	w.Header().Set("X-Content-SHA256", rec.SHA256)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": rec.OriginalName}))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func (s *Server) handlePinFile(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authenticateRequest(w, r)
	if !ok {
		return
	}
	rec, err := s.store.GetFile(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "file not found")
		return
	}
	if !s.requireProjectAccess(w, r, principal, rec.ProjectID, domain.ScopeFileWrite) {
		return
	}
	var body struct {
		Pinned bool `json:"pinned"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid pin payload")
		return
	}
	if err := s.store.SetFilePinned(r.Context(), rec.ID, body.Pinned, s.cfg.FileRetentionDays); err != nil {
		writeError(w, http.StatusInternalServerError, "update pin failed")
		return
	}
	updated, err := s.store.GetFile(r.Context(), rec.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "reload file failed")
		return
	}
	s.recordAudit(r, principal, "file.pin", rec.ProjectID, rec.ID, "ok", fmt.Sprintf("pinned=%v", body.Pinned))
	writeJSON(w, http.StatusOK, map[string]any{"file": updated})
}

func (s *Server) handleDeleteFile(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authenticateRequest(w, r)
	if !ok {
		return
	}
	rec, err := s.store.GetFile(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "file not found")
		return
	}
	if !s.requireProjectAccess(w, r, principal, rec.ProjectID, domain.ScopeFileWrite) {
		return
	}
	if err := s.store.DeleteFile(r.Context(), rec.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "delete file metadata failed")
		return
	}
	_ = s.files.Remove(rec.ID)
	s.recordAudit(r, principal, "file.delete", rec.ProjectID, rec.ID, "ok", rec.OriginalName)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "file_id": rec.ID})
}

func (s *Server) handleListClipboard(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authenticateRequest(w, r)
	if !ok {
		return
	}
	proj, err := s.store.GetProjectBySlug(r.Context(), r.PathValue("slug"))
	if err != nil {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	if !s.requireProjectAccess(w, r, principal, proj.ID, domain.ScopeClipRead) {
		return
	}
	// Returns non-secret metadata ONLY.
	items := s.vault.ListByProject(proj.ID, s.now())
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handlePutClipboard(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authenticateRequest(w, r)
	if !ok {
		return
	}
	proj, err := s.store.GetProjectBySlug(r.Context(), r.PathValue("slug"))
	if err != nil {
		writeError(w, http.StatusNotFound, "project not found")
		return
	}
	if !s.requireProjectAccess(w, r, principal, proj.ID, domain.ScopeClipWrite) {
		return
	}

	var body struct {
		Label        string `json:"label"`
		SecretBase64 string `json:"secret_base64"`
		TTLSeconds   int    `json:"ttl_seconds"`
		MaxReads     int    `json:"max_reads"`
		AllowRawRead bool   `json:"allow_raw_read"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid clipboard payload")
		return
	}
	rawBytes, err := base64.StdEncoding.DecodeString(body.SecretBase64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "secret_base64 must be valid base64")
		return
	}
	defer security.ZeroBytes(rawBytes)

	ttl := s.cfg.ClipDefaultTTL
	if body.TTLSeconds > 0 {
		ttl = time.Duration(body.TTLSeconds) * time.Second
	}
	meta, err := s.vault.Put(clipboard.PutInput{
		ProjectID:      proj.ID,
		ProjectSlug:    proj.Slug,
		CreatorAgentID: principal.AgentID,
		CreatorDisplay: principal.DisplayName,
		Label:          body.Label,
		Secret:         rawBytes,
		TTL:            ttl,
		MaxReads:       body.MaxReads,
		AllowRawRead:   body.AllowRawRead,
		Now:            s.now(),
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAudit(r, principal, "clipboard.put", proj.ID, meta.Handle, "ok", fmt.Sprintf("label=%s allow_raw=%v max_reads=%d", meta.Label, meta.AllowRawRead, meta.MaxReads))
	s.broker.Publish(Event{
		Type:        "clipboard.created",
		ProjectID:   proj.ID,
		ProjectSlug: proj.Slug,
		Payload:     meta,
	}, func(p domain.Principal) bool {
		return s.canAccessProject(context.Background(), p, proj.ID, domain.ScopeClipRead)
	})
	writeJSON(w, http.StatusCreated, map[string]any{"slot": meta})
}

func (s *Server) handleConsumeClipboard(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authenticateRequest(w, r)
	if !ok {
		return
	}
	handle := r.PathValue("handle")
	peek, err := s.vault.PeekMeta(handle, s.now())
	if err != nil {
		writeError(w, http.StatusNotFound, "clipboard slot not found or expired")
		return
	}
	if !s.requireProjectAccess(w, r, principal, peek.ProjectID, domain.ScopeClipRead) {
		return
	}

	var body struct {
		Mode string `json:"mode"` // "inject" (blind local injection) or "raw"
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid consume payload")
		return
	}
	mode := strings.ToLower(strings.TrimSpace(body.Mode))
	if mode != "inject" && mode != "raw" {
		writeError(w, http.StatusBadRequest, "mode must be 'inject' or 'raw'")
		return
	}
	rawRequested := mode == "raw"

	secretBytes, updatedMeta, err := s.vault.Take(handle, rawRequested, s.now())
	if err != nil {
		if errors.Is(err, clipboard.ErrRawReadForbidden) {
			s.recordAudit(r, principal, "clipboard.raw_denied", peek.ProjectID, handle, "denied", "allow_raw_read=false")
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		writeError(w, http.StatusNotFound, "clipboard slot not found or expired")
		return
	}
	defer security.ZeroBytes(secretBytes)

	s.recordAudit(r, principal, "clipboard.consume", peek.ProjectID, handle, "ok", fmt.Sprintf("mode=%s remaining=%d", mode, updatedMeta.RemainingReads))
	writeJSON(w, http.StatusOK, map[string]any{
		"slot":          updatedMeta,
		"secret_base64": base64.StdEncoding.EncodeToString(secretBytes),
	})
}

func (s *Server) handleBurnClipboard(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authenticateRequest(w, r)
	if !ok {
		return
	}
	handle := r.PathValue("handle")
	peek, err := s.vault.PeekMeta(handle, s.now())
	if err != nil {
		writeError(w, http.StatusNotFound, "clipboard slot not found or expired")
		return
	}
	if !s.requireProjectAccess(w, r, principal, peek.ProjectID, domain.ScopeClipWrite) {
		return
	}
	s.vault.Burn(handle)
	s.recordAudit(r, principal, "clipboard.burn", peek.ProjectID, handle, "ok", "")
	s.broker.Publish(Event{
		Type:        "clipboard.burned",
		ProjectID:   peek.ProjectID,
		ProjectSlug: peek.ProjectSlug,
		Payload:     map[string]string{"handle": handle},
	}, func(p domain.Principal) bool {
		return s.canAccessProject(context.Background(), p, peek.ProjectID, domain.ScopeClipRead)
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "burned", "handle": handle})
}

func (s *Server) handleListGrants(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authenticateRequest(w, r)
	if !ok {
		return
	}
	filterProj := ""
	if principal.Role != domain.RoleAdmin {
		filterProj = principal.ProjectID
	}
	grants, err := s.store.ListGrants(r.Context(), filterProj)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list grants failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"grants": grants})
}

func (s *Server) handleRequestGrant(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authenticateRequest(w, r)
	if !ok {
		return
	}
	var body struct {
		SourceProject string   `json:"source_project"`
		TargetProject string   `json:"target_project"`
		Scopes        []string `json:"scopes"`
		Reason        string   `json:"reason"`
		TTLSeconds    int      `json:"ttl_seconds"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid grant request")
		return
	}
	sourceSlug := strings.TrimSpace(body.SourceProject)
	if principal.Role != domain.RoleAdmin {
		sourceSlug = principal.ProjectSlug
	}
	sourceProj, err := s.store.GetProjectBySlug(r.Context(), sourceSlug)
	if err != nil {
		writeError(w, http.StatusNotFound, "source project not found")
		return
	}
	targetProj, err := s.store.GetProjectBySlug(r.Context(), strings.TrimSpace(body.TargetProject))
	if err != nil {
		writeError(w, http.StatusNotFound, "target project not found")
		return
	}
	if sourceProj.ID == targetProj.ID {
		writeError(w, http.StatusBadRequest, "source and target projects must be different")
		return
	}
	ttl := domain.DefaultGrantTTL
	if body.TTLSeconds > 0 {
		ttl = time.Duration(body.TTLSeconds) * time.Second
		if ttl > domain.MaxGrantTTL {
			ttl = domain.MaxGrantTTL
		}
	}
	reason := strings.TrimSpace(body.Reason)
	if reason == "" {
		writeError(w, http.StatusBadRequest, "reason is required for cross-project grant requests")
		return
	}

	grant, err := s.store.CreateGrant(r.Context(), domain.Grant{
		SourceProjectID:      sourceProj.ID,
		SourceProjectSlug:    sourceProj.Slug,
		TargetProjectID:      targetProj.ID,
		TargetProjectSlug:    targetProj.Slug,
		RequesterAgentID:     principal.AgentID,
		RequesterDisplayName: principal.DisplayName,
		Scopes:               body.Scopes,
		Reason:               reason,
		Status:               domain.GrantPending,
		CreatedAt:            s.now(),
		ExpiresAt:            s.now().Add(ttl),
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAudit(r, principal, "grant.request", targetProj.ID, grant.ID, "pending", fmt.Sprintf("%s -> %s (%s)", sourceProj.Slug, targetProj.Slug, strings.Join(grant.Scopes, ",")))
	s.broker.Publish(Event{
		Type:        "grant.requested",
		ProjectID:   targetProj.ID,
		ProjectSlug: targetProj.Slug,
		Payload:     grant,
	}, func(p domain.Principal) bool {
		return p.Role == domain.RoleAdmin || p.ProjectID == sourceProj.ID || p.ProjectID == targetProj.ID
	})
	writeJSON(w, http.StatusCreated, map[string]any{"grant": grant})
}

func (s *Server) handleApproveGrant(w http.ResponseWriter, r *http.Request) {
	s.decideGrant(w, r, domain.GrantApproved)
}

func (s *Server) handleDenyGrant(w http.ResponseWriter, r *http.Request) {
	s.decideGrant(w, r, domain.GrantDenied)
}

func (s *Server) handleRevokeGrant(w http.ResponseWriter, r *http.Request) {
	s.decideGrant(w, r, domain.GrantRevoked)
}

func (s *Server) decideGrant(w http.ResponseWriter, r *http.Request, status string) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	grantID := r.PathValue("id")
	grant, err := s.store.DecideGrant(r.Context(), grantID, status, admin.DisplayName)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "grant not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "update grant failed")
		return
	}
	s.recordAudit(r, admin, "grant."+status, grant.TargetProjectID, grant.ID, "ok", fmt.Sprintf("%s -> %s", grant.SourceProjectSlug, grant.TargetProjectSlug))
	s.broker.Publish(Event{
		Type:        "grant.updated",
		ProjectID:   grant.TargetProjectID,
		ProjectSlug: grant.TargetProjectSlug,
		Payload:     grant,
	}, func(p domain.Principal) bool {
		return p.Role == domain.RoleAdmin || p.ProjectID == grant.SourceProjectID || p.ProjectID == grant.TargetProjectID
	})
	writeJSON(w, http.StatusOK, map[string]any{"grant": grant})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authenticateRequest(w, r)
	if !ok {
		return
	}
	projectFilter := ""
	if principal.Role != domain.RoleAdmin {
		projectFilter = principal.ProjectID
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			limit = parsed
		}
	}
	events, err := s.store.ListAudit(r.Context(), projectFilter, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "list audit failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}
