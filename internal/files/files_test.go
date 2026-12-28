package files

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestFileStoreDetectsCorruption(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	payload := []byte("verified cross-os build artifact payload")
	size, digest, err := st.Save("file-123", bytes.NewReader(payload), 1024)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if size != int64(len(payload)) {
		t.Fatalf("size mismatch: got %d want %d", size, len(payload))
	}

	// Valid blob verifies and reads back identically.
	rc, err := st.OpenVerified("file-123", digest)
	if err != nil {
		t.Fatalf("OpenVerified valid: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %q want %q", got, payload)
	}

	// Corrupt one byte on disk -> OpenVerified MUST reject with ErrIntegrityMismatch.
	blobPath := filepath.Join(dir, "file-123.blob")
	if err := os.WriteFile(blobPath, []byte("tampered cross-os build artifact payload"), 0o600); err != nil {
		t.Fatalf("tamper blob: %v", err)
	}
	if _, err := st.OpenVerified("file-123", digest); !errors.Is(err, ErrIntegrityMismatch) {
		t.Fatalf("expected ErrIntegrityMismatch, got %v", err)
	}
}

func TestFileStoreEnforcesSizeCap(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	oversized := bytes.Repeat([]byte("A"), 200)
	if _, _, err := st.Save("too-big", bytes.NewReader(oversized), 100); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}
}
