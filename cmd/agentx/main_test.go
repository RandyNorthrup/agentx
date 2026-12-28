package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RandyNorthrup/agentx/internal/config"
	"github.com/RandyNorthrup/agentx/internal/domain"
	"github.com/RandyNorthrup/agentx/internal/hub"
)

func TestCLIEndToEndWorkflow(t *testing.T) {
	dir := t.TempDir()
	srv, adminToken, err := hub.New(config.HubConfig{
		Bind:                "127.0.0.1:0",
		DataDir:             dir,
		ClipDefaultTTL:      domain.DefaultClipboardTTL,
		ClipMaxTTL:          domain.MaxClipboardTTL,
		FileMaxBytes:        domain.MaxFileBytes,
		FileRetentionDays:   domain.DefaultFileRetentionDays,
		BlockSecretLiterals: true,
	}, nil)
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.ServeListener(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
	})

	hubURL := "https://" + ln.Addr().String()
	adminCfg := filepath.Join(dir, "admin.toml")

	execCLI := func(stdin string, cliArgs ...string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		if err := run(cliArgs, strings.NewReader(stdin), &out, &errBuf); err != nil {
			t.Fatalf("cli %v failed: %v (stderr=%s)", cliArgs, err, errBuf.String())
		}
		return out.String()
	}

	// 1. Configure admin client via CLI.
	execCLI("", "config", "init", "--hub-url", hubURL, "--ca-sha256", srv.PKI().CASHA256, "--token", adminToken, "--out", adminCfg)

	// 2. Verify health & create project.
	healthOut := execCLI("", "health", "--config", adminCfg)
	if !strings.Contains(healthOut, `"status": "ok"`) {
		t.Fatalf("unexpected health output: %s", healthOut)
	}
	execCLI("", "project", "create", "--config", adminCfg, "payments")

	// 3. Enroll an agent via CLI & save its scoped client.toml.
	enrollOut := execCLI("", "agent", "enroll", "--config", adminCfg, "--project", "payments", "--provider", "anthropic", "--host", "linux-pc")
	var enrolled struct {
		Agent    domain.Agent `json:"agent"`
		Token    string       `json:"token"`
		CASHA256 string       `json:"ca_sha256"`
	}
	if err := json.Unmarshal([]byte(enrollOut), &enrolled); err != nil {
		t.Fatalf("parse enroll output: %v (%s)", err, enrollOut)
	}
	if enrolled.Agent.DisplayName != "Maya · payments" {
		t.Fatalf("expected Maya · payments, got %q", enrolled.Agent.DisplayName)
	}
	agentCfg := filepath.Join(dir, "agent.toml")
	execCLI("", "config", "init", "--hub-url", hubURL, "--ca-sha256", enrolled.CASHA256, "--token", enrolled.Token, "--project", "payments", "--out", agentCfg)

	// 4. Send chat + put/inject blind clipboard secret via stdin -> 0600 file.
	execCLI("", "chat", "send", "--config", agentCfg, "Ready for release")
	clipOut := execCLI("CLI-SECRET-PAYLOAD-42", "clip", "put", "--config", agentCfg, "--label", "db", "--stdin")
	var slot domain.ClipboardMeta
	_ = json.Unmarshal([]byte(clipOut), &slot)

	injectedPath := filepath.Join(dir, "injected.txt")
	injOut := execCLI("", "clip", "inject", "--config", agentCfg, "--to-file", injectedPath, slot.Handle)
	if strings.Contains(injOut, "CLI-SECRET-PAYLOAD-42") {
		t.Fatalf("secret leaked into CLI stdout: %s", injOut)
	}
	gotSecret, err := os.ReadFile(injectedPath)
	if err != nil || string(gotSecret) != "CLI-SECRET-PAYLOAD-42" {
		t.Fatalf("injected file mismatch: %q err=%v", gotSecret, err)
	}

	// 5. Zero-friction LAN self-enrollment via 'agentx join' (no pre-shared token, auto-pins TLS 1.3 CA).
	selfCfg := filepath.Join(dir, "self-joined.toml")
	joinOut := execCLI("", "join", "--hub", hubURL, "--project", "lobby", "--provider", "any", "--host", "air-box", "--out", selfCfg)
	if !strings.Contains(joinOut, "Maya · lobby") || !strings.Contains(joinOut, `"status": "enrolled"`) {
		t.Fatalf("unexpected join output: %s", joinOut)
	}
	execCLI("", "chat", "send", "--config", selfCfg, "Self-enrolled cleanly on LAN!")
	histOut := execCLI("", "chat", "history", "--config", selfCfg)
	if !strings.Contains(histOut, "Self-enrolled cleanly on LAN!") {
		t.Fatalf("self-enrolled chat missing: %s", histOut)
	}
}
