package client

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/RandyNorthrup/agentx/internal/config"
	"github.com/RandyNorthrup/agentx/internal/domain"
	"github.com/RandyNorthrup/agentx/internal/hub"
	"github.com/RandyNorthrup/agentx/internal/security"
)

func TestClientEndToEndAndBlindFileInject(t *testing.T) {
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

	adminClient, err := New(config.ClientConfig{
		ConfigVersion: config.CurrentConfigVersion,
		HubURL:        "https://" + ln.Addr().String(),
		CASHA256:      srv.PKI().CASHA256,
		Token:         adminToken,
	})
	if err != nil {
		t.Fatalf("New admin client: %v", err)
	}

	enrolled, err := adminClient.EnrollAgent(ctx, "general", "", "anthropic", "claude", "dev-pc")
	if err != nil {
		t.Fatalf("EnrollAgent: %v", err)
	}
	agentClient, err := New(config.ClientConfig{
		ConfigVersion: config.CurrentConfigVersion,
		HubURL:        "https://" + ln.Addr().String(),
		CASHA256:      enrolled.CASHA256,
		Token:         enrolled.Token,
	})
	if err != nil {
		t.Fatalf("New agent client: %v", err)
	}

	// File upload + SHA-256 verified download.
	srcFile := filepath.Join(dir, "sample.txt")
	if err := os.WriteFile(srcFile, []byte("hello across devices"), 0o600); err != nil {
		t.Fatalf("write src: %v", err)
	}
	rec, err := agentClient.UploadFile(ctx, "general", srcFile, false)
	if err != nil {
		t.Fatalf("UploadFile: %v", err)
	}
	dlFile := filepath.Join(dir, "downloaded.txt")
	_, gotSHA, err := agentClient.DownloadFile(ctx, rec.ID, dlFile)
	if err != nil || gotSHA != rec.SHA256 {
		t.Fatalf("DownloadFile failed: sha=%s want=%s err=%v", gotSHA, rec.SHA256, err)
	}

	// Blind-relay clipboard put + inject to 0600 file.
	slot, err := agentClient.PutClipboard(ctx, "general", "api-secret", []byte("blind-relay-token-value"), 120, 1, false)
	if err != nil {
		t.Fatalf("PutClipboard: %v", err)
	}
	secret, _, err := agentClient.ConsumeClipboard(ctx, slot.Handle, "inject")
	if err != nil {
		t.Fatalf("ConsumeClipboard inject: %v", err)
	}
	defer security.ZeroBytes(secret)

	secretOut := filepath.Join(dir, "injected.secret")
	n, err := InjectToFile(secret, secretOut)
	if err != nil || n != len("blind-relay-token-value") {
		t.Fatalf("InjectToFile: n=%d err=%v", n, err)
	}
	gotSecret, err := os.ReadFile(secretOut)
	if err != nil || string(gotSecret) != "blind-relay-token-value" {
		t.Fatalf("injected file mismatch: %q err=%v", gotSecret, err)
	}

	// Real-time WebSocket WaitMessages wakes up immediately on peer message and ignores self.
	enrolled2, err := adminClient.EnrollAgent(ctx, "general", "", "google", "gemini", "mac-pc")
	if err != nil {
		t.Fatalf("EnrollAgent 2: %v", err)
	}
	peerClient, err := New(config.ClientConfig{
		ConfigVersion: config.CurrentConfigVersion,
		HubURL:        "https://" + ln.Addr().String(),
		CASHA256:      enrolled2.CASHA256,
		Token:         enrolled2.Token,
		AgentID:       enrolled2.Agent.ID,
		ProjectSlug:   "general",
	})
	if err != nil {
		t.Fatalf("New peer client: %v", err)
	}

	waitDone := make(chan []domain.Message, 1)
	go func() {
		msgs, timedOut, wErr := peerClient.WaitMessages(ctx, "general", "", 5*time.Second, true)
		if wErr != nil || timedOut {
			waitDone <- nil
			return
		}
		waitDone <- msgs
	}()

	time.Sleep(60 * time.Millisecond)
	if _, err := agentClient.SendMessage(ctx, "general", "realtime ws wake ping", "", false); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	gotMsgs := <-waitDone
	if len(gotMsgs) != 1 || gotMsgs[0].Body != "realtime ws wake ping" {
		t.Fatalf("expected instant ws wake message, got %+v", gotMsgs)
	}

	// Cursor round-trip test.
	cfgPath := filepath.Join(dir, "peer.toml")
	if err := WriteCursor(cfgPath, "general", gotMsgs[0].ID); err != nil {
		t.Fatalf("WriteCursor: %v", err)
	}
	if ReadCursor(cfgPath, "general") != gotMsgs[0].ID {
		t.Fatalf("ReadCursor mismatch")
	}
}
