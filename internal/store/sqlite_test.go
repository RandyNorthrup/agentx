package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/RandyNorthrup/agentx/internal/domain"
	"github.com/RandyNorthrup/agentx/internal/security"
)

func TestStoreProjectsAgentsGrantsAndBackup(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "hub.sqlite")

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	_, adminHash, err := security.GenerateToken(security.TokenPrefixAdmin)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	if err := st.SetAdminTokenHash(ctx, adminHash); err != nil {
		t.Fatalf("SetAdminTokenHash: %v", err)
	}

	alpha, err := st.CreateProject(ctx, "alpha", "Alpha service")
	if err != nil {
		t.Fatalf("CreateProject alpha: %v", err)
	}
	beta, err := st.CreateProject(ctx, "beta", "Beta service")
	if err != nil {
		t.Fatalf("CreateProject beta: %v", err)
	}

	agentA, tokenA, err := st.CreateAgent(ctx, "alpha", "", "anthropic", "claude", "linux-box")
	if err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	if agentA.DisplayName != "Maya · alpha" || agentA.Handle != "maya@alpha" {
		t.Fatalf("unexpected identity: %+v", agentA)
	}

	principal, err := st.AuthenticateToken(ctx, tokenA)
	if err != nil || principal.AgentID != agentA.ID || principal.ProjectID != alpha.ID {
		t.Fatalf("AuthenticateToken failed: principal=%+v err=%v", principal, err)
	}

	// Default cross-project access is denied.
	ok, err := st.HasActiveGrant(ctx, alpha.ID, beta.ID, domain.ScopeChatRead, time.Now().UTC())
	if err != nil || ok {
		t.Fatalf("expected no active grant by default, ok=%v err=%v", ok, err)
	}

	// Create and approve cross-project grant.
	grant, err := st.CreateGrant(ctx, domain.Grant{
		SourceProjectID:      alpha.ID,
		TargetProjectID:      beta.ID,
		RequesterAgentID:     agentA.ID,
		RequesterDisplayName: agentA.DisplayName,
		Scopes:               []string{domain.ScopeChatRead},
		Reason:               "need release notes",
		Status:               domain.GrantPending,
		ExpiresAt:            time.Now().UTC().Add(10 * time.Minute),
	})
	if err != nil {
		t.Fatalf("CreateGrant: %v", err)
	}
	if _, err := st.DecideGrant(ctx, grant.ID, domain.GrantApproved, "Operator · admin"); err != nil {
		t.Fatalf("DecideGrant approve: %v", err)
	}
	ok, err = st.HasActiveGrant(ctx, alpha.ID, beta.ID, domain.ScopeChatRead, time.Now().UTC())
	if err != nil || !ok {
		t.Fatalf("expected active grant after approval, ok=%v err=%v", ok, err)
	}
	// Unscoped action remains denied.
	okWrite, _ := st.HasActiveGrant(ctx, alpha.ID, beta.ID, domain.ScopeChatWrite, time.Now().UTC())
	if okWrite {
		t.Fatal("expected ungranted scope chat:write to remain false")
	}

	// Online backup round-trip preserves exact data.
	backupPath := filepath.Join(dir, "backup.sqlite")
	if err := st.BackupTo(ctx, backupPath); err != nil {
		t.Fatalf("BackupTo: %v", err)
	}
	restored, err := Open(backupPath)
	if err != nil {
		t.Fatalf("Open backup: %v", err)
	}
	defer func() { _ = restored.Close() }()
	projects, err := restored.ListProjects(ctx)
	if err != nil || len(projects) != 2 {
		t.Fatalf("expected 2 projects in restored backup, got %d (err=%v)", len(projects), err)
	}
}
