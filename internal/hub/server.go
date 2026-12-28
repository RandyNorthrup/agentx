package hub

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"github.com/RandyNorthrup/agentx/internal/clipboard"
	"github.com/RandyNorthrup/agentx/internal/config"
	"github.com/RandyNorthrup/agentx/internal/domain"
	"github.com/RandyNorthrup/agentx/internal/files"
	"github.com/RandyNorthrup/agentx/internal/security"
	"github.com/RandyNorthrup/agentx/internal/store"
	"github.com/RandyNorthrup/agentx/internal/ui"
)

const (
	sessionCookieName    = "agentx_session"
	sessionTTL           = 24 * time.Hour
	sweepInterval        = 60 * time.Second
	httpReadHeaderTime   = 15 * time.Second
	httpIdleTimeout      = 120 * time.Second
	shutdownGraceTimeout = 5 * time.Second
	defaultProjectSlug   = "general"
)

type sessionEntry struct {
	principal domain.Principal
	expiresAt time.Time
}

// Server is the central LAN-only TLS 1.3 AgentX Hub.
type Server struct {
	cfg       config.HubConfig
	store     *store.Store
	files     *files.Storage
	vault     *clipboard.Vault
	pki       *security.PKIBundle
	broker    *Broker
	logger    *slog.Logger
	startedAt time.Time
	nowFn     func() time.Time

	sessionMu sync.RWMutex
	sessions  map[string]sessionEntry

	stopOnce sync.Once
	stopCh   chan struct{}
}

// New initializes Hub storage, local TLS 1.3 PKI, RAM-only clipboard vault, and default project.
// On first initialization, initialAdminToken returns the one-time operator admin token; on restarts it is empty.
func New(cfg config.HubConfig, logger *slog.Logger) (srv *Server, initialAdminToken string, err error) {
	if err := cfg.Validate(); err != nil {
		return nil, "", err
	}
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}

	st, err := store.Open(filepath.Join(cfg.DataDir, "hub.sqlite"))
	if err != nil {
		return nil, "", fmt.Errorf("open hub store: %w", err)
	}
	fileStore, err := files.New(filepath.Join(cfg.DataDir, "files"))
	if err != nil {
		_ = st.Close()
		return nil, "", fmt.Errorf("init file store: %w", err)
	}
	pki, err := security.EnsurePKI(filepath.Join(cfg.DataDir, "pki"), cfg.AdvertiseHosts)
	if err != nil {
		_ = st.Close()
		return nil, "", fmt.Errorf("init local pki: %w", err)
	}

	ctx := context.Background()
	if _, err := st.GetAdminTokenHash(ctx); errors.Is(err, store.ErrNotFound) {
		plain, hashHex, genErr := security.GenerateToken(security.TokenPrefixAdmin)
		if genErr != nil {
			_ = st.Close()
			return nil, "", genErr
		}
		if err := st.SetAdminTokenHash(ctx, hashHex); err != nil {
			_ = st.Close()
			return nil, "", err
		}
		initialAdminToken = plain
	} else if err != nil {
		_ = st.Close()
		return nil, "", err
	}

	projects, err := st.ListProjects(ctx)
	if err != nil {
		_ = st.Close()
		return nil, "", err
	}
	if len(projects) == 0 {
		if _, err := st.CreateProject(ctx, defaultProjectSlug, "Default isolated workspace"); err != nil {
			_ = st.Close()
			return nil, "", err
		}
	}

	srv = &Server{
		cfg:       cfg,
		store:     st,
		files:     fileStore,
		vault:     clipboard.NewVault(cfg.ClipDefaultTTL, cfg.ClipMaxTTL),
		pki:       pki,
		broker:    NewBroker(),
		logger:    logger,
		startedAt: time.Now().UTC(),
		nowFn:     func() time.Time { return time.Now().UTC() },
		sessions:  make(map[string]sessionEntry),
		stopCh:    make(chan struct{}),
	}

	go srv.sweeperLoop()
	return srv, initialAdminToken, nil
}

// Store exposes the underlying Hub store for local admin CLI maintenance commands.
func (s *Server) Store() *store.Store {
	return s.store
}

// PKI exposes the active Hub local CA and leaf metadata.
func (s *Server) PKI() *security.PKIBundle {
	return s.pki
}

// ResetAdminToken rotates the Hub admin token and invalidates all active Web UI sessions.
func (s *Server) ResetAdminToken(ctx context.Context) (string, error) {
	plain, hashHex, err := security.GenerateToken(security.TokenPrefixAdmin)
	if err != nil {
		return "", err
	}
	if err := s.store.SetAdminTokenHash(ctx, hashHex); err != nil {
		return "", err
	}
	s.sessionMu.Lock()
	clear(s.sessions)
	s.sessionMu.Unlock()
	return plain, nil
}

// Close stops background sweepers, zeroizes all RAM clipboard slots, and closes SQLite.
func (s *Server) Close() error {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
	s.vault.Close()
	return s.store.Close()
}

func (s *Server) now() time.Time {
	return s.nowFn()
}

func (s *Server) sweeperLoop() {
	ticker := time.NewTicker(sweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.RunSweep(context.Background())
		}
	}
}

// RunSweep prunes expired clipboard slots, expired sessions, and expired unpinned files.
func (s *Server) RunSweep(ctx context.Context) (expiredClips, expiredFiles int) {
	now := s.now()
	expiredClips = s.vault.SweepExpired(now)

	s.sessionMu.Lock()
	for id, entry := range s.sessions {
		if now.After(entry.expiresAt) {
			delete(s.sessions, id)
		}
	}
	s.sessionMu.Unlock()

	removed, err := s.store.DeleteExpiredFiles(ctx, now)
	if err != nil {
		s.logger.Warn("file expiry sweep failed", "error", err)
		return expiredClips, 0
	}
	for _, rec := range removed {
		if err := s.files.Remove(rec.ID); err != nil {
			s.logger.Warn("remove expired file blob failed", "file_id", rec.ID, "error", err)
		}
		expiredFiles++
	}
	return expiredClips, expiredFiles
}

// Handler returns the complete HTTP handler chain with private-network enforcement and security headers.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.Handle("GET /llms.txt", ui.GuideHandler())
	mux.Handle("GET /api/v1/agent-guide", ui.GuideHandler())
	mux.HandleFunc("POST /api/v1/enroll", s.handleSelfEnroll)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/v1/auth/me", s.handleMe)

	mux.HandleFunc("GET /api/v1/projects", s.handleListProjects)
	mux.HandleFunc("POST /api/v1/projects", s.handleCreateProject)
	mux.HandleFunc("PATCH /api/v1/projects/{slug}/lock", s.handleLockProject)

	mux.HandleFunc("GET /api/v1/projects/{slug}/agents", s.handleListAgents)
	mux.HandleFunc("POST /api/v1/projects/{slug}/agents", s.handleCreateAgent)
	mux.HandleFunc("DELETE /api/v1/agents/{id}", s.handleRevokeAgent)

	mux.HandleFunc("GET /api/v1/projects/{slug}/messages", s.handleListMessages)
	mux.HandleFunc("GET /api/v1/projects/{slug}/messages/wait", s.handleWaitMessages)
	mux.HandleFunc("POST /api/v1/projects/{slug}/messages", s.handleSendMessage)
	mux.HandleFunc("DELETE /api/v1/projects/{slug}/messages", s.handlePurgeMessages)

	mux.HandleFunc("GET /api/v1/projects/{slug}/files", s.handleListFiles)
	mux.HandleFunc("POST /api/v1/projects/{slug}/files", s.handleUploadFile)
	mux.HandleFunc("GET /api/v1/files/{id}", s.handleDownloadFile)
	mux.HandleFunc("PATCH /api/v1/files/{id}/pin", s.handlePinFile)
	mux.HandleFunc("DELETE /api/v1/files/{id}", s.handleDeleteFile)

	mux.HandleFunc("GET /api/v1/projects/{slug}/clipboard", s.handleListClipboard)
	mux.HandleFunc("POST /api/v1/projects/{slug}/clipboard", s.handlePutClipboard)
	mux.HandleFunc("POST /api/v1/clipboard/{handle}/consume", s.handleConsumeClipboard)
	mux.HandleFunc("DELETE /api/v1/clipboard/{handle}", s.handleBurnClipboard)

	mux.HandleFunc("GET /api/v1/grants", s.handleListGrants)
	mux.HandleFunc("POST /api/v1/grants", s.handleRequestGrant)
	mux.HandleFunc("POST /api/v1/grants/{id}/approve", s.handleApproveGrant)
	mux.HandleFunc("POST /api/v1/grants/{id}/deny", s.handleDenyGrant)
	mux.HandleFunc("POST /api/v1/grants/{id}/revoke", s.handleRevokeGrant)

	mux.HandleFunc("GET /api/v1/audit", s.handleListAudit)
	mux.HandleFunc("GET /api/v1/ws", s.handleWS)

	mux.Handle("/", ui.Handler())

	return security.RequirePrivateNetwork(s.withSecurityHeaders(mux))
}

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		next.ServeHTTP(w, r)
	})
}

// ListenAndServe starts the TLS 1.3 Hub on the configured private address until ctx is canceled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Bind)
	if err != nil {
		return fmt.Errorf("listen %s: %w", s.cfg.Bind, err)
	}
	return s.ServeListener(ctx, ln)
}

// ServeListener serves TLS 1.3 on an existing listener (used by production ListenAndServe and tests).
func (s *Server) ServeListener(ctx context.Context, ln net.Listener) error {
	tlsListener := tls.NewListener(ln, security.ServerTLSConfig(s.pki))
	httpSrv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: httpReadHeaderTime,
		IdleTimeout:       httpIdleTimeout,
	}

	errCh := make(chan error, 1)
	go func() {
		err := httpSrv.Serve(tlsListener)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), shutdownGraceTimeout)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		return <-errCh
	case err := <-errCh:
		return err
	}
}
