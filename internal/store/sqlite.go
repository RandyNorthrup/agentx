package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/RandyNorthrup/agentx/internal/domain"
	"github.com/RandyNorthrup/agentx/internal/security"
)

const (
	storeDirMode         = 0o700
	storeDBFileMode      = 0o600
	sqliteBusyTimeoutMS  = 5000
	adminMetaKey         = "admin_token_hash"
	defaultAuditLimit    = 100
	maxAuditLimit        = 500
	schemaMigrationV1SQL = `
CREATE TABLE IF NOT EXISTS hub_meta (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
	id TEXT PRIMARY KEY,
	slug TEXT UNIQUE NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
	id TEXT PRIMARY KEY,
	project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	human_name TEXT NOT NULL,
	handle TEXT UNIQUE NOT NULL,
	display_name TEXT NOT NULL,
	provider TEXT NOT NULL DEFAULT 'any',
	model TEXT NOT NULL DEFAULT '',
	host TEXT NOT NULL DEFAULT '',
	role TEXT NOT NULL DEFAULT 'agent',
	token_hash TEXT UNIQUE NOT NULL,
	created_at TEXT NOT NULL,
	last_seen_at TEXT,
	revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_agents_project ON agents(project_id);

CREATE TABLE IF NOT EXISTS messages (
	id TEXT PRIMARY KEY,
	project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	sender_agent_id TEXT NOT NULL,
	sender_display_name TEXT NOT NULL,
	sender_handle TEXT NOT NULL,
	body TEXT NOT NULL,
	reply_to_id TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_project_time ON messages(project_id, created_at);

CREATE TABLE IF NOT EXISTS files (
	id TEXT PRIMARY KEY,
	project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	uploader_agent_id TEXT NOT NULL,
	uploader_display_name TEXT NOT NULL,
	original_name TEXT NOT NULL,
	content_type TEXT NOT NULL,
	size_bytes INTEGER NOT NULL,
	sha256 TEXT NOT NULL,
	pinned INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	expires_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_files_project_time ON files(project_id, created_at);

CREATE TABLE IF NOT EXISTS grants (
	id TEXT PRIMARY KEY,
	source_project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	target_project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	requester_agent_id TEXT NOT NULL,
	requester_display_name TEXT NOT NULL,
	scopes_json TEXT NOT NULL,
	reason TEXT NOT NULL,
	status TEXT NOT NULL,
	approved_by TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	decided_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_grants_lookup ON grants(source_project_id, target_project_id, status);

CREATE TABLE IF NOT EXISTS audit_events (
	id TEXT PRIMARY KEY,
	actor_id TEXT NOT NULL,
	actor_display TEXT NOT NULL,
	action TEXT NOT NULL,
	project_id TEXT NOT NULL DEFAULT '',
	target_id TEXT NOT NULL DEFAULT '',
	outcome TEXT NOT NULL,
	detail TEXT NOT NULL DEFAULT '',
	remote_ip TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at DESC);
`
)

// Store errors.
var (
	ErrNotFound     = errors.New("record not found")
	ErrAlreadyExist = errors.New("record already exists")
	ErrUnauthorized = errors.New("invalid or revoked token")
)

// Store manages persistent AgentX state in a WAL-mode SQLite database.
type Store struct {
	db   *sql.DB
	path string
}

// Open initializes or opens the SQLite WAL database and runs numbered forward migrations.
func Open(dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), storeDirMode); err != nil {
		return nil, fmt.Errorf("create store dir: %w", err)
	}
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(%d)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)",
		filepath.ToSlash(dbPath), sqliteBusyTimeoutMS)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Single writer pool prevents SQLITE_BUSY contention across concurrent HTTP/WS handlers.
	db.SetMaxOpenConns(1)

	s := &Store{db: db, path: dbPath}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	_ = os.Chmod(dbPath, storeDBFileMode)
	return s, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS schema_migrations (
	version INTEGER PRIMARY KEY,
	applied_at TEXT NOT NULL
);`); err != nil {
		return fmt.Errorf("init schema_migrations: %w", err)
	}

	var applied int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM schema_migrations WHERE version = 1`).Scan(&applied)
	if err != nil {
		return fmt.Errorf("check migration v1: %w", err)
	}
	if applied == 0 {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration v1: %w", err)
		}
		if _, err := tx.ExecContext(ctx, schemaMigrationV1SQL); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("apply migration v1: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES (1, ?)`, formatTime(time.Now().UTC())); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration v1: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration v1: %w", err)
		}
	}

	var appliedV2 int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM schema_migrations WHERE version = 2`).Scan(&appliedV2); err != nil {
		return fmt.Errorf("check migration v2: %w", err)
	}
	if appliedV2 == 0 {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration v2: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `ALTER TABLE projects ADD COLUMN locked INTEGER NOT NULL DEFAULT 0`); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("apply migration v2: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES (2, ?)`, formatTime(time.Now().UTC())); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration v2: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration v2: %w", err)
		}
	}
	return nil
}

// SetAdminTokenHash stores or rotates the Hub operator admin token SHA-256 hash.
func (s *Store) SetAdminTokenHash(ctx context.Context, hashHex string) error {
	if !security.IsValidSHA256Hex(hashHex) {
		return errors.New("invalid admin token hash")
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO hub_meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		adminMetaKey, strings.ToLower(hashHex))
	return err
}

// GetAdminTokenHash retrieves the stored operator admin token SHA-256 hash.
func (s *Store) GetAdminTokenHash(ctx context.Context) (string, error) {
	var hash string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM hub_meta WHERE key = ?`, adminMetaKey).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return hash, err
}

// CreateProject creates a new isolated project boundary.
func (s *Store) CreateProject(ctx context.Context, slug, description string) (domain.Project, error) {
	if err := domain.ValidateSlug(slug); err != nil {
		return domain.Project{}, err
	}
	id, err := security.GenerateUUID()
	if err != nil {
		return domain.Project{}, err
	}
	now := time.Now().UTC()
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO projects(id, slug, description, created_at) VALUES (?, ?, ?, ?)`,
		id, slug, strings.TrimSpace(description), formatTime(now))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return domain.Project{}, fmt.Errorf("%w: project %q", ErrAlreadyExist, slug)
		}
		return domain.Project{}, fmt.Errorf("insert project: %w", err)
	}
	return domain.Project{
		ID:          id,
		Slug:        slug,
		Description: strings.TrimSpace(description),
		CreatedAt:   now,
	}, nil
}

// GetProjectBySlug returns a project by its unique slug.
func (s *Store) GetProjectBySlug(ctx context.Context, slug string) (domain.Project, error) {
	var p domain.Project
	var lockedInt int
	var createdStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, slug, description, locked, created_at FROM projects WHERE slug = ?`, slug).
		Scan(&p.ID, &p.Slug, &p.Description, &lockedInt, &createdStr)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Project{}, ErrNotFound
	}
	if err != nil {
		return domain.Project{}, err
	}
	p.Locked = lockedInt == 1
	p.CreatedAt = parseTime(createdStr)
	return p, nil
}

// SetProjectLocked updates whether LAN self-enrollment is restricted to admin-only on a project.
func (s *Store) SetProjectLocked(ctx context.Context, slug string, locked bool) (domain.Project, error) {
	lockedInt := 0
	if locked {
		lockedInt = 1
	}
	res, err := s.db.ExecContext(ctx, `UPDATE projects SET locked = ? WHERE slug = ?`, lockedInt, slug)
	if err != nil {
		return domain.Project{}, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return domain.Project{}, ErrNotFound
	}
	return s.GetProjectBySlug(ctx, slug)
}

// ListProjects returns all projects ordered by slug.
func (s *Store) ListProjects(ctx context.Context) ([]domain.Project, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, slug, description, locked, created_at FROM projects ORDER BY slug ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]domain.Project, 0)
	for rows.Next() {
		var p domain.Project
		var lockedInt int
		var createdStr string
		if err := rows.Scan(&p.ID, &p.Slug, &p.Description, &lockedInt, &createdStr); err != nil {
			return nil, err
		}
		p.Locked = lockedInt == 1
		p.CreatedAt = parseTime(createdStr)
		out = append(out, p)
	}
	return out, rows.Err()
}

// CreateAgent enrolls a new agent in a project, assigns a collision-free human name & handle,
// and returns the created Agent alongside its one-time plaintext bearer token.
func (s *Store) CreateAgent(ctx context.Context, projectSlug, preferredHumanName, provider, model, host string) (domain.Agent, string, error) {
	proj, err := s.GetProjectBySlug(ctx, projectSlug)
	if err != nil {
		return domain.Agent{}, "", err
	}

	existingHandles, err := s.listHandlesForProject(ctx, proj.ID)
	if err != nil {
		return domain.Agent{}, "", err
	}
	humanName, handle, displayName, err := domain.AssignIdentity(proj.Slug, existingHandles, preferredHumanName)
	if err != nil {
		return domain.Agent{}, "", err
	}

	id, err := security.GenerateUUID()
	if err != nil {
		return domain.Agent{}, "", err
	}
	plainToken, tokenHash, err := security.GenerateToken(security.TokenPrefixAgent)
	if err != nil {
		return domain.Agent{}, "", err
	}

	cleanProvider := strings.TrimSpace(provider)
	if cleanProvider == "" {
		cleanProvider = "any"
	}
	now := time.Now().UTC()
	_, err = s.db.ExecContext(ctx, `
INSERT INTO agents(id, project_id, human_name, handle, display_name, provider, model, host, role, token_hash, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, proj.ID, humanName, handle, displayName, cleanProvider, strings.TrimSpace(model), strings.TrimSpace(host), domain.RoleAgent, tokenHash, formatTime(now))
	if err != nil {
		return domain.Agent{}, "", fmt.Errorf("insert agent: %w", err)
	}

	return domain.Agent{
		ID:          id,
		ProjectID:   proj.ID,
		ProjectSlug: proj.Slug,
		HumanName:   humanName,
		Handle:      handle,
		DisplayName: displayName,
		Provider:    cleanProvider,
		Model:       strings.TrimSpace(model),
		Host:        strings.TrimSpace(host),
		Role:        domain.RoleAgent,
		CreatedAt:   now,
	}, plainToken, nil
}

func (s *Store) listHandlesForProject(ctx context.Context, projectID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT handle FROM agents WHERE project_id = ?`, projectID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var handles []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		handles = append(handles, h)
	}
	return handles, rows.Err()
}

// AuthenticateToken validates a bearer token against the admin hash or an active enrolled agent.
func (s *Store) AuthenticateToken(ctx context.Context, plaintextToken string) (domain.Principal, error) {
	if strings.TrimSpace(plaintextToken) == "" {
		return domain.Principal{}, ErrUnauthorized
	}
	adminHash, err := s.GetAdminTokenHash(ctx)
	if err == nil && security.VerifyTokenHash(plaintextToken, adminHash) {
		return domain.Principal{
			Role:        domain.RoleAdmin,
			AgentID:     "admin",
			DisplayName: "Operator · admin",
			Handle:      "operator@admin",
		}, nil
	}

	digest := security.HashToken(plaintextToken)
	var p domain.Principal
	var revoked sql.NullString
	err = s.db.QueryRowContext(ctx, `
SELECT a.id, a.project_id, pr.slug, a.display_name, a.handle, a.role, a.revoked_at
FROM agents a
JOIN projects pr ON pr.id = a.project_id
WHERE a.token_hash = ?`, digest).
		Scan(&p.AgentID, &p.ProjectID, &p.ProjectSlug, &p.DisplayName, &p.Handle, &p.Role, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Principal{}, ErrUnauthorized
	}
	if err != nil {
		return domain.Principal{}, err
	}
	if revoked.Valid && revoked.String != "" {
		return domain.Principal{}, ErrUnauthorized
	}

	_, _ = s.db.ExecContext(ctx, `UPDATE agents SET last_seen_at = ? WHERE id = ?`, formatTime(time.Now().UTC()), p.AgentID)
	return p, nil
}

// ListAgents returns agents belonging to a project (or all agents if projectID is empty).
func (s *Store) ListAgents(ctx context.Context, projectID string) ([]domain.Agent, error) {
	query := `
SELECT a.id, a.project_id, p.slug, a.human_name, a.handle, a.display_name, a.provider, a.model, a.host, a.role, a.created_at, a.last_seen_at, a.revoked_at
FROM agents a
JOIN projects p ON p.id = a.project_id`
	var args []any
	if projectID != "" {
		query += ` WHERE a.project_id = ?`
		args = append(args, projectID)
	}
	query += ` ORDER BY a.created_at ASC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]domain.Agent, 0)
	for rows.Next() {
		var a domain.Agent
		var createdStr string
		var lastSeen, revoked sql.NullString
		if err := rows.Scan(&a.ID, &a.ProjectID, &a.ProjectSlug, &a.HumanName, &a.Handle, &a.DisplayName,
			&a.Provider, &a.Model, &a.Host, &a.Role, &createdStr, &lastSeen, &revoked); err != nil {
			return nil, err
		}
		a.CreatedAt = parseTime(createdStr)
		if lastSeen.Valid && lastSeen.String != "" {
			t := parseTime(lastSeen.String)
			a.LastSeenAt = &t
		}
		if revoked.Valid && revoked.String != "" {
			t := parseTime(revoked.String)
			a.RevokedAt = &t
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// RevokeAgent marks an agent token revoked immediately.
func (s *Store) RevokeAgent(ctx context.Context, agentID string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE agents SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`,
		formatTime(time.Now().UTC()), agentID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// CreateMessage persists a chat message in a project room.
func (s *Store) CreateMessage(ctx context.Context, msg domain.Message) (domain.Message, error) {
	if msg.ID == "" {
		id, err := security.GenerateUUID()
		if err != nil {
			return domain.Message{}, err
		}
		msg.ID = id
	}
	if msg.CreatedAt.IsZero() {
		msg.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO messages(id, project_id, sender_agent_id, sender_display_name, sender_handle, body, reply_to_id, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		msg.ID, msg.ProjectID, msg.SenderAgentID, msg.SenderDisplayName, msg.SenderHandle, msg.Body, msg.ReplyToID, formatTime(msg.CreatedAt))
	if err != nil {
		return domain.Message{}, fmt.Errorf("insert message: %w", err)
	}
	return msg, nil
}

// ListMessages retrieves recent messages in chronological order for a single project.
func (s *Store) ListMessages(ctx context.Context, projectID string, limit int, searchQuery string) ([]domain.Message, error) {
	if limit <= 0 {
		limit = domain.DefaultMessageLimit
	}
	if limit > domain.MaxMessageLimit {
		limit = domain.MaxMessageLimit
	}
	q := `
SELECT m.id, m.project_id, p.slug, m.sender_agent_id, m.sender_display_name, m.sender_handle, m.body, m.reply_to_id, m.created_at
FROM messages m
JOIN projects p ON p.id = m.project_id
WHERE m.project_id = ?`
	args := []any{projectID}
	if trimmed := strings.TrimSpace(searchQuery); trimmed != "" {
		q += ` AND (LOWER(m.body) LIKE ? OR LOWER(m.sender_display_name) LIKE ?)`
		pattern := "%" + strings.ToLower(trimmed) + "%"
		args = append(args, pattern, pattern)
	}
	q += ` ORDER BY m.created_at DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	rev := make([]domain.Message, 0)
	for rows.Next() {
		var m domain.Message
		var createdStr string
		if err := rows.Scan(&m.ID, &m.ProjectID, &m.ProjectSlug, &m.SenderAgentID,
			&m.SenderDisplayName, &m.SenderHandle, &m.Body, &m.ReplyToID, &createdStr); err != nil {
			return nil, err
		}
		m.CreatedAt = parseTime(createdStr)
		rev = append(rev, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Reverse to chronological ascending order.
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev, nil
}

// ListMessagesAfter returns messages strictly newer than afterID (by SQLite rowid order)
// inside projectID. When excludeAgentID is non-empty, messages sent by that agent are skipped.
func (s *Store) ListMessagesAfter(ctx context.Context, projectID, afterID string, limit int, excludeAgentID string) ([]domain.Message, error) {
	if limit <= 0 {
		limit = domain.DefaultMessageLimit
	}
	if limit > domain.MaxMessageLimit {
		limit = domain.MaxMessageLimit
	}

	var afterRowID int64
	if strings.TrimSpace(afterID) != "" {
		err := s.db.QueryRowContext(ctx,
			`SELECT rowid FROM messages WHERE id = ? AND project_id = ?`, afterID, projectID).
			Scan(&afterRowID)
		if errors.Is(err, sql.ErrNoRows) {
			// Unknown/purged cursor: return latest messages rather than silently dropping everything.
			afterRowID = 0
		} else if err != nil {
			return nil, err
		}
	}

	q := `
SELECT m.id, m.project_id, p.slug, m.sender_agent_id, m.sender_display_name, m.sender_handle, m.body, m.reply_to_id, m.created_at
FROM messages m
JOIN projects p ON p.id = m.project_id
WHERE m.project_id = ? AND m.rowid > ?`
	args := []any{projectID, afterRowID}
	if strings.TrimSpace(excludeAgentID) != "" {
		q += ` AND m.sender_agent_id != ?`
		args = append(args, excludeAgentID)
	}
	q += ` ORDER BY m.rowid ASC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]domain.Message, 0)
	for rows.Next() {
		var m domain.Message
		var createdStr string
		if err := rows.Scan(&m.ID, &m.ProjectID, &m.ProjectSlug, &m.SenderAgentID,
			&m.SenderDisplayName, &m.SenderHandle, &m.Body, &m.ReplyToID, &createdStr); err != nil {
			return nil, err
		}
		m.CreatedAt = parseTime(createdStr)
		out = append(out, m)
	}
	return out, rows.Err()
}

// PurgeMessages deletes all chat history for a project.
func (s *Store) PurgeMessages(ctx context.Context, projectID string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM messages WHERE project_id = ?`, projectID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CreateFile records metadata for an uploaded project file.
func (s *Store) CreateFile(ctx context.Context, rec domain.FileRecord) error {
	var exp any
	if rec.ExpiresAt != nil {
		exp = formatTime(*rec.ExpiresAt)
	}
	pinnedInt := 0
	if rec.Pinned {
		pinnedInt = 1
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO files(id, project_id, uploader_agent_id, uploader_display_name, original_name, content_type, size_bytes, sha256, pinned, created_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.ProjectID, rec.UploaderAgentID, rec.UploaderDisplayName, rec.OriginalName,
		rec.ContentType, rec.SizeBytes, rec.SHA256, pinnedInt, formatTime(rec.CreatedAt), exp)
	return err
}

// GetFile loads a file metadata record by ID.
func (s *Store) GetFile(ctx context.Context, fileID string) (domain.FileRecord, error) {
	var rec domain.FileRecord
	var pinnedInt int
	var createdStr string
	var exp sql.NullString
	err := s.db.QueryRowContext(ctx, `
SELECT f.id, f.project_id, p.slug, f.uploader_agent_id, f.uploader_display_name, f.original_name, f.content_type, f.size_bytes, f.sha256, f.pinned, f.created_at, f.expires_at
FROM files f
JOIN projects p ON p.id = f.project_id
WHERE f.id = ?`, fileID).
		Scan(&rec.ID, &rec.ProjectID, &rec.ProjectSlug, &rec.UploaderAgentID, &rec.UploaderDisplayName,
			&rec.OriginalName, &rec.ContentType, &rec.SizeBytes, &rec.SHA256, &pinnedInt, &createdStr, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.FileRecord{}, ErrNotFound
	}
	if err != nil {
		return domain.FileRecord{}, err
	}
	rec.Pinned = pinnedInt == 1
	rec.CreatedAt = parseTime(createdStr)
	if exp.Valid && exp.String != "" {
		t := parseTime(exp.String)
		rec.ExpiresAt = &t
	}
	return rec, nil
}

// ListFiles lists active files inside a project.
func (s *Store) ListFiles(ctx context.Context, projectID string) ([]domain.FileRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT f.id, f.project_id, p.slug, f.uploader_agent_id, f.uploader_display_name, f.original_name, f.content_type, f.size_bytes, f.sha256, f.pinned, f.created_at, f.expires_at
FROM files f
JOIN projects p ON p.id = f.project_id
WHERE f.project_id = ?
ORDER BY f.created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]domain.FileRecord, 0)
	for rows.Next() {
		var rec domain.FileRecord
		var pinnedInt int
		var createdStr string
		var exp sql.NullString
		if err := rows.Scan(&rec.ID, &rec.ProjectID, &rec.ProjectSlug, &rec.UploaderAgentID, &rec.UploaderDisplayName,
			&rec.OriginalName, &rec.ContentType, &rec.SizeBytes, &rec.SHA256, &pinnedInt, &createdStr, &exp); err != nil {
			return nil, err
		}
		rec.Pinned = pinnedInt == 1
		rec.CreatedAt = parseTime(createdStr)
		if exp.Valid && exp.String != "" {
			t := parseTime(exp.String)
			rec.ExpiresAt = &t
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// SetFilePinned pins or unpins a file (pinned files have NULL expires_at; unpinned get retentionDays).
func (s *Store) SetFilePinned(ctx context.Context, fileID string, pinned bool, retentionDays int) error {
	pinnedInt := 0
	var exp any
	if pinned {
		pinnedInt = 1
		exp = nil
	} else {
		exp = formatTime(time.Now().UTC().AddDate(0, 0, retentionDays))
	}
	res, err := s.db.ExecContext(ctx, `UPDATE files SET pinned = ?, expires_at = ? WHERE id = ?`, pinnedInt, exp, fileID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteFile deletes a file metadata row.
func (s *Store) DeleteFile(ctx context.Context, fileID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM files WHERE id = ?`, fileID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteExpiredFiles removes metadata for unpinned files whose expires_at <= now and returns deleted records.
func (s *Store) DeleteExpiredFiles(ctx context.Context, now time.Time) ([]domain.FileRecord, error) {
	nowStr := formatTime(now.UTC())
	rows, err := s.db.QueryContext(ctx, `
SELECT f.id, f.project_id, p.slug, f.uploader_agent_id, f.uploader_display_name, f.original_name, f.content_type, f.size_bytes, f.sha256, f.pinned, f.created_at, f.expires_at
FROM files f
JOIN projects p ON p.id = f.project_id
WHERE f.pinned = 0 AND f.expires_at IS NOT NULL AND f.expires_at <= ?`, nowStr)
	if err != nil {
		return nil, err
	}
	var expired []domain.FileRecord
	for rows.Next() {
		var rec domain.FileRecord
		var pinnedInt int
		var createdStr string
		var exp sql.NullString
		if err := rows.Scan(&rec.ID, &rec.ProjectID, &rec.ProjectSlug, &rec.UploaderAgentID, &rec.UploaderDisplayName,
			&rec.OriginalName, &rec.ContentType, &rec.SizeBytes, &rec.SHA256, &pinnedInt, &createdStr, &exp); err != nil {
			_ = rows.Close()
			return nil, err
		}
		rec.CreatedAt = parseTime(createdStr)
		if exp.Valid && exp.String != "" {
			t := parseTime(exp.String)
			rec.ExpiresAt = &t
		}
		expired = append(expired, rec)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if len(expired) == 0 {
		return nil, nil
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM files WHERE pinned = 0 AND expires_at IS NOT NULL AND expires_at <= ?`, nowStr); err != nil {
		return nil, err
	}
	return expired, nil
}

// CreateGrant stores a cross-project access grant request.
func (s *Store) CreateGrant(ctx context.Context, g domain.Grant) (domain.Grant, error) {
	if err := domain.ValidateScopes(g.Scopes); err != nil {
		return domain.Grant{}, err
	}
	if g.ID == "" {
		id, err := security.GenerateUUID()
		if err != nil {
			return domain.Grant{}, err
		}
		g.ID = id
	}
	if g.CreatedAt.IsZero() {
		g.CreatedAt = time.Now().UTC()
	}
	if g.Status == "" {
		g.Status = domain.GrantPending
	}
	scopesBytes, err := json.Marshal(g.Scopes)
	if err != nil {
		return domain.Grant{}, err
	}
	var decided any
	if g.DecidedAt != nil {
		decided = formatTime(*g.DecidedAt)
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO grants(id, source_project_id, target_project_id, requester_agent_id, requester_display_name, scopes_json, reason, status, approved_by, created_at, expires_at, decided_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		g.ID, g.SourceProjectID, g.TargetProjectID, g.RequesterAgentID, g.RequesterDisplayName,
		string(scopesBytes), strings.TrimSpace(g.Reason), g.Status, g.ApprovedBy,
		formatTime(g.CreatedAt), formatTime(g.ExpiresAt), decided)
	if err != nil {
		return domain.Grant{}, fmt.Errorf("insert grant: %w", err)
	}
	return g, nil
}

// DecideGrant updates a grant's lifecycle status (approved, denied, revoked).
func (s *Store) DecideGrant(ctx context.Context, grantID, status, approvedBy string) (domain.Grant, error) {
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx,
		`UPDATE grants SET status = ?, approved_by = ?, decided_at = ? WHERE id = ?`,
		status, approvedBy, formatTime(now), grantID)
	if err != nil {
		return domain.Grant{}, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return domain.Grant{}, ErrNotFound
	}
	return s.GetGrant(ctx, grantID)
}

// GetGrant returns a grant by ID.
func (s *Store) GetGrant(ctx context.Context, grantID string) (domain.Grant, error) {
	var g domain.Grant
	var scopesJSON, createdStr, expiresStr string
	var decided sql.NullString
	err := s.db.QueryRowContext(ctx, `
SELECT gr.id, gr.source_project_id, sp.slug, gr.target_project_id, tp.slug,
       gr.requester_agent_id, gr.requester_display_name, gr.scopes_json, gr.reason,
       gr.status, gr.approved_by, gr.created_at, gr.expires_at, gr.decided_at
FROM grants gr
JOIN projects sp ON sp.id = gr.source_project_id
JOIN projects tp ON tp.id = gr.target_project_id
WHERE gr.id = ?`, grantID).
		Scan(&g.ID, &g.SourceProjectID, &g.SourceProjectSlug, &g.TargetProjectID, &g.TargetProjectSlug,
			&g.RequesterAgentID, &g.RequesterDisplayName, &scopesJSON, &g.Reason,
			&g.Status, &g.ApprovedBy, &createdStr, &expiresStr, &decided)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Grant{}, ErrNotFound
	}
	if err != nil {
		return domain.Grant{}, err
	}
	if err := json.Unmarshal([]byte(scopesJSON), &g.Scopes); err != nil {
		return domain.Grant{}, err
	}
	g.CreatedAt = parseTime(createdStr)
	g.ExpiresAt = parseTime(expiresStr)
	if decided.Valid && decided.String != "" {
		t := parseTime(decided.String)
		g.DecidedAt = &t
	}
	return g, nil
}

// ListGrants lists all grants (or those involving projectID when specified).
func (s *Store) ListGrants(ctx context.Context, projectID string) ([]domain.Grant, error) {
	q := `
SELECT gr.id, gr.source_project_id, sp.slug, gr.target_project_id, tp.slug,
       gr.requester_agent_id, gr.requester_display_name, gr.scopes_json, gr.reason,
       gr.status, gr.approved_by, gr.created_at, gr.expires_at, gr.decided_at
FROM grants gr
JOIN projects sp ON sp.id = gr.source_project_id
JOIN projects tp ON tp.id = gr.target_project_id`
	var args []any
	if projectID != "" {
		q += ` WHERE gr.source_project_id = ? OR gr.target_project_id = ?`
		args = append(args, projectID, projectID)
	}
	q += ` ORDER BY gr.created_at DESC`

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]domain.Grant, 0)
	for rows.Next() {
		var g domain.Grant
		var scopesJSON, createdStr, expiresStr string
		var decided sql.NullString
		if err := rows.Scan(&g.ID, &g.SourceProjectID, &g.SourceProjectSlug, &g.TargetProjectID, &g.TargetProjectSlug,
			&g.RequesterAgentID, &g.RequesterDisplayName, &scopesJSON, &g.Reason,
			&g.Status, &g.ApprovedBy, &createdStr, &expiresStr, &decided); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(scopesJSON), &g.Scopes); err != nil {
			return nil, err
		}
		g.CreatedAt = parseTime(createdStr)
		g.ExpiresAt = parseTime(expiresStr)
		if decided.Valid && decided.String != "" {
			t := parseTime(decided.String)
			g.DecidedAt = &t
		}
		if g.Status == domain.GrantApproved && time.Now().UTC().After(g.ExpiresAt) {
			g.Status = domain.GrantExpired
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// HasActiveGrant checks whether an approved, unrevoked, unexpired cross-project grant authorizes scope.
func (s *Store) HasActiveGrant(ctx context.Context, sourceProjectID, targetProjectID, scope string, now time.Time) (bool, error) {
	if sourceProjectID == "" || targetProjectID == "" {
		return false, nil
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT scopes_json FROM grants
WHERE source_project_id = ? AND target_project_id = ? AND status = ? AND expires_at > ?`,
		sourceProjectID, targetProjectID, domain.GrantApproved, formatTime(now.UTC()))
	if err != nil {
		return false, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var scopesJSON string
		if err := rows.Scan(&scopesJSON); err != nil {
			return false, err
		}
		var scopes []string
		if err := json.Unmarshal([]byte(scopesJSON), &scopes); err != nil {
			continue
		}
		for _, sScope := range scopes {
			if sScope == scope {
				return true, nil
			}
		}
	}
	return false, rows.Err()
}

// AppendAudit records a redacted security/activity audit event.
func (s *Store) AppendAudit(ctx context.Context, ev domain.AuditEvent) error {
	if ev.ID == "" {
		id, err := security.GenerateUUID()
		if err != nil {
			return err
		}
		ev.ID = id
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO audit_events(id, actor_id, actor_display, action, project_id, target_id, outcome, detail, remote_ip, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.ID, ev.ActorID, ev.ActorDisplay, ev.Action, ev.ProjectID, ev.TargetID, ev.Outcome, ev.Detail, ev.RemoteIP, formatTime(ev.CreatedAt))
	return err
}

// ListAudit retrieves recent redacted audit records.
func (s *Store) ListAudit(ctx context.Context, projectID string, limit int) ([]domain.AuditEvent, error) {
	if limit <= 0 {
		limit = defaultAuditLimit
	}
	if limit > maxAuditLimit {
		limit = maxAuditLimit
	}
	q := `SELECT id, actor_id, actor_display, action, project_id, target_id, outcome, detail, remote_ip, created_at FROM audit_events`
	var args []any
	if projectID != "" {
		q += ` WHERE project_id = ?`
		args = append(args, projectID)
	}
	q += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]domain.AuditEvent, 0)
	for rows.Next() {
		var ev domain.AuditEvent
		var createdStr string
		if err := rows.Scan(&ev.ID, &ev.ActorID, &ev.ActorDisplay, &ev.Action, &ev.ProjectID, &ev.TargetID, &ev.Outcome, &ev.Detail, &ev.RemoteIP, &createdStr); err != nil {
			return nil, err
		}
		ev.CreatedAt = parseTime(createdStr)
		out = append(out, ev)
	}
	return out, rows.Err()
}

// BackupTo creates a transactionally consistent online backup of the SQLite database.
func (s *Store) BackupTo(ctx context.Context, destPath string) error {
	if err := os.MkdirAll(filepath.Dir(destPath), storeDirMode); err != nil {
		return fmt.Errorf("create backup dir: %w", err)
	}
	_ = os.Remove(destPath)
	_, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, destPath)
	if err != nil {
		return fmt.Errorf("sqlite vacuum backup: %w", err)
	}
	_ = os.Chmod(destPath, storeDBFileMode)
	return nil
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}
