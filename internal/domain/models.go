package domain

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Version is the semantic version of AgentX, overridable via linker flags.
var Version = "0.1.3"

// Protocol and resource limits (named constants — no unexplained literals).
const (
	DefaultHubPort           = 8443
	MaxFileBytes             = 100 * 1024 * 1024
	DefaultFileRetentionDays = 7
	MaxClipboardBytes        = 1 * 1024 * 1024
	DefaultClipboardTTL      = 5 * time.Minute
	MaxClipboardTTL          = 60 * time.Minute
	DefaultClipboardMaxReads = 1
	MaxClipboardMaxReads     = 50
	MaxClipboardSlots        = 1000
	MaxMessageBytes          = 64 * 1024
	MaxProjectSlugLen        = 48
	MaxAgentNameLen          = 32
	MaxOriginalFilenameLen   = 180
	DefaultMessageLimit      = 100
	MaxMessageLimit          = 500
	DefaultGrantTTL          = 15 * time.Minute
	MaxGrantTTL              = 24 * time.Hour
	CertExpiryWarningDays    = 30
)

// Principal roles.
const (
	RoleAdmin = "admin"
	RoleAgent = "agent"
)

// Cross-project grant capability scopes.
const (
	ScopeChatRead  = "chat:read"
	ScopeChatWrite = "chat:write"
	ScopeFileRead  = "file:read"
	ScopeFileWrite = "file:write"
	ScopeClipRead  = "clip:read"
	ScopeClipWrite = "clip:write"
)

// Grant lifecycle statuses.
const (
	GrantPending  = "pending"
	GrantApproved = "approved"
	GrantDenied   = "denied"
	GrantRevoked  = "revoked"
	GrantExpired  = "expired"
)

var (
	slugRegexp      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)
	humanNameRegexp = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9 -]{0,31}$`)
	validScopes     = map[string]struct{}{
		ScopeChatRead:  {},
		ScopeChatWrite: {},
		ScopeFileRead:  {},
		ScopeFileWrite: {},
		ScopeClipRead:  {},
		ScopeClipWrite: {},
	}
)

// Domain validation errors.
var (
	ErrInvalidSlug      = errors.New("invalid project slug: use 1-48 lowercase letters, digits, '-' or '_'")
	ErrInvalidHumanName = errors.New("invalid human name: start with a letter and use 1-32 letters, digits, spaces, or '-'")
	ErrInvalidScope     = errors.New("invalid cross-project grant scope")
	ErrInvalidFilename  = errors.New("invalid filename")
)

// Project is an isolated workspace boundary for agents, chat, files, and clipboard slots.
type Project struct {
	ID          string    `json:"id"`
	Slug        string    `json:"slug"`
	Description string    `json:"description"`
	Locked      bool      `json:"locked"`
	CreatedAt   time.Time `json:"created_at"`
}

// Agent represents an enrolled AI agent or operator client bound to a single project.
type Agent struct {
	ID          string     `json:"id"`
	ProjectID   string     `json:"project_id"`
	ProjectSlug string     `json:"project_slug"`
	HumanName   string     `json:"human_name"`
	Handle      string     `json:"handle"`
	DisplayName string     `json:"display_name"`
	Provider    string     `json:"provider"`
	Model       string     `json:"model"`
	Host        string     `json:"host"`
	Role        string     `json:"role"`
	CreatedAt   time.Time  `json:"created_at"`
	LastSeenAt  *time.Time `json:"last_seen_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
}

// Principal describes the authenticated caller on an HTTP/WebSocket request.
type Principal struct {
	Role        string
	AgentID     string
	ProjectID   string
	ProjectSlug string
	DisplayName string
	Handle      string
}

// Message is a persistent chat message inside a project room.
type Message struct {
	ID                string    `json:"id"`
	ProjectID         string    `json:"project_id"`
	ProjectSlug       string    `json:"project_slug"`
	SenderAgentID     string    `json:"sender_agent_id"`
	SenderDisplayName string    `json:"sender_display_name"`
	SenderHandle      string    `json:"sender_handle"`
	Body              string    `json:"body"`
	ReplyToID         string    `json:"reply_to_id,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
}

// FileRecord tracks a content-addressed file uploaded to a project room.
type FileRecord struct {
	ID                  string     `json:"id"`
	ProjectID           string     `json:"project_id"`
	ProjectSlug         string     `json:"project_slug"`
	UploaderAgentID     string     `json:"uploader_agent_id"`
	UploaderDisplayName string     `json:"uploader_display_name"`
	OriginalName        string     `json:"original_name"`
	ContentType         string     `json:"content_type"`
	SizeBytes           int64      `json:"size_bytes"`
	SHA256              string     `json:"sha256"`
	Pinned              bool       `json:"pinned"`
	CreatedAt           time.Time  `json:"created_at"`
	ExpiresAt           *time.Time `json:"expires_at,omitempty"`
}

// ClipboardMeta describes an active RAM-only encrypted clipboard slot without exposing its secret.
type ClipboardMeta struct {
	ID                 string    `json:"id"`
	Handle             string    `json:"handle"`
	ProjectID          string    `json:"project_id"`
	ProjectSlug        string    `json:"project_slug"`
	CreatorAgentID     string    `json:"creator_agent_id"`
	CreatorDisplayName string    `json:"creator_display_name"`
	Label              string    `json:"label"`
	AllowRawRead       bool      `json:"allow_raw_read"`
	MaxReads           int       `json:"max_reads"`
	RemainingReads     int       `json:"remaining_reads"`
	SizeBytes          int       `json:"size_bytes"`
	CreatedAt          time.Time `json:"created_at"`
	ExpiresAt          time.Time `json:"expires_at"`
}

// Grant authorizes explicit, time-limited, operator-approved cross-project access.
type Grant struct {
	ID                   string     `json:"id"`
	SourceProjectID      string     `json:"source_project_id"`
	SourceProjectSlug    string     `json:"source_project_slug"`
	TargetProjectID      string     `json:"target_project_id"`
	TargetProjectSlug    string     `json:"target_project_slug"`
	RequesterAgentID     string     `json:"requester_agent_id"`
	RequesterDisplayName string     `json:"requester_display_name"`
	Scopes               []string   `json:"scopes"`
	Reason               string     `json:"reason"`
	Status               string     `json:"status"`
	ApprovedBy           string     `json:"approved_by,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
	ExpiresAt            time.Time  `json:"expires_at"`
	DecidedAt            *time.Time `json:"decided_at,omitempty"`
}

// AuditEvent is an append-only redacted security and activity record.
type AuditEvent struct {
	ID           string    `json:"id"`
	ActorID      string    `json:"actor_id"`
	ActorDisplay string    `json:"actor_display"`
	Action       string    `json:"action"`
	ProjectID    string    `json:"project_id,omitempty"`
	TargetID     string    `json:"target_id,omitempty"`
	Outcome      string    `json:"outcome"`
	Detail       string    `json:"detail,omitempty"`
	RemoteIP     string    `json:"remote_ip,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

// ValidateSlug verifies a project slug conforms to URL-safe lowercase constraints.
func ValidateSlug(slug string) error {
	if len(slug) == 0 || len(slug) > MaxProjectSlugLen || !slugRegexp.MatchString(slug) {
		return fmt.Errorf("%w: %q", ErrInvalidSlug, slug)
	}
	return nil
}

// ValidateHumanName verifies an agent's human-facing first name.
func ValidateHumanName(name string) error {
	trimmed := strings.TrimSpace(name)
	if len(trimmed) == 0 || len(trimmed) > MaxAgentNameLen || !humanNameRegexp.MatchString(trimmed) {
		return fmt.Errorf("%w: %q", ErrInvalidHumanName, name)
	}
	return nil
}

// ValidateScopes verifies every requested cross-project grant scope is recognized.
func ValidateScopes(scopes []string) error {
	if len(scopes) == 0 {
		return fmt.Errorf("%w: at least one scope is required", ErrInvalidScope)
	}
	seen := make(map[string]struct{}, len(scopes))
	for _, s := range scopes {
		if _, ok := validScopes[s]; !ok {
			return fmt.Errorf("%w: %q", ErrInvalidScope, s)
		}
		if _, dup := seen[s]; dup {
			return fmt.Errorf("%w: duplicate scope %q", ErrInvalidScope, s)
		}
		seen[s] = struct{}{}
	}
	return nil
}

// SanitizeFilename strips directory traversal components and control characters from a display filename.
func SanitizeFilename(raw string) (string, error) {
	cleaned := strings.ReplaceAll(raw, "\\", "/")
	base := filepath.Base(cleaned)
	base = strings.TrimSpace(base)
	if base == "" || base == "." || base == ".." || base == "/" {
		return "", fmt.Errorf("%w: %q", ErrInvalidFilename, raw)
	}
	var b strings.Builder
	b.Grow(len(base))
	for _, r := range base {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' || r == 0 {
			continue
		}
		b.WriteRune(r)
	}
	safe := strings.TrimSpace(b.String())
	if safe == "" || safe == "." || safe == ".." {
		return "", fmt.Errorf("%w: %q", ErrInvalidFilename, raw)
	}
	if len(safe) > MaxOriginalFilenameLen {
		safe = safe[:MaxOriginalFilenameLen]
	}
	return safe, nil
}
