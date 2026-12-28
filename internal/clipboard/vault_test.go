package clipboard

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/RandyNorthrup/agentx/internal/security"
)

func TestVaultBlindRelayAndTTL(t *testing.T) {
	vault := NewVault(5*time.Minute, 60*time.Minute)
	defer vault.Close()

	base := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	secret := []byte("super-sensitive-db-password-98765")

	// Default blind-relay slot: allow_raw_read=false, max_reads=1.
	meta, err := vault.Put(PutInput{
		ProjectID:      "proj-1",
		ProjectSlug:    "billing",
		CreatorAgentID: "agent-1",
		CreatorDisplay: "Maya · billing",
		Label:          "prod-db-pass",
		Secret:         secret,
		TTL:            2 * time.Minute,
		MaxReads:       1,
		AllowRawRead:   false,
		Now:            base,
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if !strings.HasPrefix(meta.Handle, HandlePrefix) {
		t.Fatalf("expected clip: prefix, got %q", meta.Handle)
	}

	// Raw LLM read MUST be forbidden on blind-relay slot and must NOT consume the read.
	if _, _, err := vault.Take(meta.Handle, true, base.Add(10*time.Second)); !errors.Is(err, ErrRawReadForbidden) {
		t.Fatalf("expected ErrRawReadForbidden on raw read, got %v", err)
	}

	// Local blind injection (rawRequested=false) succeeds and consumes the single read.
	got, after, err := vault.Take(meta.Handle, false, base.Add(15*time.Second))
	if err != nil {
		t.Fatalf("Take inject: %v", err)
	}
	defer security.ZeroBytes(got)
	if !bytes.Equal(got, secret) {
		t.Fatalf("secret mismatch")
	}
	if after.RemainingReads != 0 {
		t.Fatalf("expected 0 remaining reads, got %d", after.RemainingReads)
	}

	// Second read MUST fail with ErrSlotNotFound (slot zeroized and burned).
	if _, _, err := vault.Take(meta.Handle, false, base.Add(20*time.Second)); !errors.Is(err, ErrSlotNotFound) {
		t.Fatalf("expected ErrSlotNotFound after max reads exhausted, got %v", err)
	}

	// TTL expiry test.
	meta2, err := vault.Put(PutInput{
		ProjectID:      "proj-1",
		ProjectSlug:    "billing",
		CreatorAgentID: "agent-1",
		CreatorDisplay: "Maya · billing",
		Label:          "short-lived",
		Secret:         []byte("ephemeral"),
		TTL:            30 * time.Second,
		MaxReads:       3,
		AllowRawRead:   true,
		Now:            base,
	})
	if err != nil {
		t.Fatalf("Put 2: %v", err)
	}
	if _, _, err := vault.Take(meta2.Handle, true, base.Add(31*time.Second)); !errors.Is(err, ErrSlotNotFound) {
		t.Fatalf("expected ErrSlotNotFound after TTL expiry, got %v", err)
	}
}
