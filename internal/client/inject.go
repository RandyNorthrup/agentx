package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	secretFileMode = 0o600
	secretDirMode  = 0o700
)

// InjectToFile writes secret bytes atomically to destPath with owner-only permissions (0600)
// without logging or returning the secret content.
func InjectToFile(secret []byte, destPath string) (int, error) {
	cleanPath := strings.TrimSpace(destPath)
	if cleanPath == "" {
		return 0, errors.New("destination path must not be empty")
	}
	if err := os.MkdirAll(filepath.Dir(cleanPath), secretDirMode); err != nil {
		return 0, fmt.Errorf("create destination directory: %w", err)
	}
	tmpPath := cleanPath + ".agentx.tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, secretFileMode)
	if err != nil {
		return 0, fmt.Errorf("create temp secret file: %w", err)
	}
	n, err := f.Write(secret)
	if err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return 0, fmt.Errorf("write secret file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return 0, fmt.Errorf("sync secret file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return 0, fmt.Errorf("close secret file: %w", err)
	}
	if err := os.Rename(tmpPath, cleanPath); err != nil {
		_ = os.Remove(tmpPath)
		return 0, fmt.Errorf("commit secret file: %w", err)
	}
	_ = os.Chmod(cleanPath, secretFileMode)
	return n, nil
}

// InjectToOSClipboard copies secret bytes into the native OS clipboard via stdin
// so the secret never appears in process command-line arguments.
func InjectToOSClipboard(ctx context.Context, secret []byte) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		if _, err := exec.LookPath("clip.exe"); err == nil {
			cmd = exec.CommandContext(ctx, "clip.exe")
		} else {
			return errors.New("clip.exe not found on Windows host")
		}
	case "darwin":
		if _, err := exec.LookPath("pbcopy"); err == nil {
			cmd = exec.CommandContext(ctx, "pbcopy")
		} else {
			return errors.New("pbcopy not found on macOS host")
		}
	default:
		switch {
		case hasBinary("wl-copy"):
			cmd = exec.CommandContext(ctx, "wl-copy")
		case hasBinary("xclip"):
			cmd = exec.CommandContext(ctx, "xclip", "-selection", "clipboard")
		case hasBinary("xsel"):
			cmd = exec.CommandContext(ctx, "xsel", "--clipboard", "--input")
		default:
			return errors.New("no OS clipboard tool found (install wl-copy, xclip, or xsel, or inject --to-file instead)")
		}
	}
	cmd.Stdin = bytes.NewReader(secret)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("write OS clipboard: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// ExecWithSecretEnv executes cmdArgs with envName set to the secret value in the child's environment only.
func ExecWithSecretEnv(ctx context.Context, envName string, secret []byte, cmdArgs []string, stdout, stderr io.Writer) error {
	cleanEnv := strings.TrimSpace(envName)
	if cleanEnv == "" || strings.Contains(cleanEnv, "=") {
		return fmt.Errorf("invalid environment variable name %q", envName)
	}
	if len(cmdArgs) == 0 {
		return errors.New("command arguments are required")
	}
	// #nosec G204 -- intentional user-specified command wrapper for blind env secret injection.
	cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...)
	cmd.Env = append(os.Environ(), cleanEnv+"="+string(secret))
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	return cmd.Run()
}

func hasBinary(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}
