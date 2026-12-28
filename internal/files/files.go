package files

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	blobDirMode  = 0o700
	blobFileMode = 0o600
)

// File storage errors.
var (
	ErrTooLarge          = errors.New("file exceeds maximum allowed size")
	ErrIntegrityMismatch = errors.New("file SHA-256 integrity verification failed")
	ErrInvalidFileID     = errors.New("invalid file id")
)

// Storage manages content-addressed encrypted-host-protected project file blobs.
type Storage struct {
	rootDir string
}

// New creates a file storage directory with owner-only permissions.
func New(rootDir string) (*Storage, error) {
	if err := os.MkdirAll(rootDir, blobDirMode); err != nil {
		return nil, fmt.Errorf("create files storage dir: %w", err)
	}
	return &Storage{rootDir: rootDir}, nil
}

func (s *Storage) blobPath(fileID string) (string, error) {
	if fileID == "" || strings.ContainsAny(fileID, `/\..`) {
		return "", fmt.Errorf("%w: %q", ErrInvalidFileID, fileID)
	}
	return filepath.Join(s.rootDir, fileID+".blob"), nil
}

// Save streams r to disk with a strict maxBytes cap, returning exact bytes written and SHA-256 hex.
func (s *Storage) Save(fileID string, r io.Reader, maxBytes int64) (int64, string, error) {
	destPath, err := s.blobPath(fileID)
	if err != nil {
		return 0, "", err
	}
	tmpPath := destPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, blobFileMode)
	if err != nil {
		return 0, "", fmt.Errorf("create temp blob: %w", err)
	}

	cleanupTmp := func() {
		_ = f.Close()
		_ = os.Remove(tmpPath)
	}

	hasher := sha256.New()
	limited := io.LimitReader(r, maxBytes+1)
	written, copyErr := io.Copy(io.MultiWriter(f, hasher), limited)
	if copyErr != nil {
		cleanupTmp()
		return 0, "", fmt.Errorf("stream blob: %w", copyErr)
	}
	if written > maxBytes {
		cleanupTmp()
		return 0, "", fmt.Errorf("%w (limit %d bytes)", ErrTooLarge, maxBytes)
	}
	if err := f.Sync(); err != nil {
		cleanupTmp()
		return 0, "", fmt.Errorf("sync blob: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return 0, "", fmt.Errorf("close blob: %w", err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return 0, "", fmt.Errorf("commit blob: %w", err)
	}
	return written, hex.EncodeToString(hasher.Sum(nil)), nil
}

// OpenVerified validates the stored blob against expectedSHA256 before returning a reader.
func (s *Storage) OpenVerified(fileID, expectedSHA256 string) (*os.File, error) {
	destPath, err := s.blobPath(fileID)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(destPath)
	if err != nil {
		return nil, err
	}
	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("hash blob: %w", err)
	}
	actualHash := hex.EncodeToString(hasher.Sum(nil))
	if actualHash != expectedSHA256 {
		_ = f.Close()
		return nil, fmt.Errorf("%w: expected %s got %s", ErrIntegrityMismatch, expectedSHA256, actualHash)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("rewind blob: %w", err)
	}
	return f, nil
}

// Remove deletes a stored file blob if present.
func (s *Storage) Remove(fileID string) error {
	destPath, err := s.blobPath(fileID)
	if err != nil {
		return err
	}
	if err := os.Remove(destPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
