package deploy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/RandyNorthrup/agentx/internal/client"
	"github.com/RandyNorthrup/agentx/internal/config"
	"github.com/RandyNorthrup/agentx/internal/security"
)

const (
	CurrentInventoryVersion = 1
	sshConnectTimeoutSec    = 8
	buildOutputDirMode      = 0o700
	remoteCommandTimeout    = 90 * time.Second
)

// Inventory describes a local (gitignored) SSH deployment fleet.
type Inventory struct {
	InventoryVersion int          `toml:"inventory_version"`
	Hub              HubTarget    `toml:"hub"`
	Hosts            []HostTarget `toml:"hosts"`
}

// HubTarget defines the LAN Hub coordinates advertised to deployed devices.
type HubTarget struct {
	URL            string `toml:"url"`
	Bind           string `toml:"bind"`
	DefaultProject string `toml:"default_project"`
}

// HostTarget defines a single SSH target host in the fleet.
type HostTarget struct {
	SSHHost   string `toml:"ssh_host"`
	OS        string `toml:"os"`
	Arch      string `toml:"arch"`
	Shell     string `toml:"shell"`
	Project   string `toml:"project"`
	AgentName string `toml:"agent_name"`
	Provider  string `toml:"provider"`
	Autostart bool   `toml:"autostart"`
}

// HostResult captures the outcome of deploying/rolling back/uninstalling on a single SSH host.
type HostResult struct {
	SSHHost     string `json:"ssh_host"`
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	Status      string `json:"status"`
	DisplayName string `json:"display_name,omitempty"`
	Handle      string `json:"handle,omitempty"`
	HealthOK    bool   `json:"health_ok"`
	Error       string `json:"error,omitempty"`
}

// LoadInventory parses and validates a TOML fleet inventory file.
func LoadInventory(path string) (Inventory, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Inventory{}, fmt.Errorf("read inventory: %w", err)
	}
	var inv Inventory
	meta, err := toml.Decode(string(raw), &inv)
	if err != nil {
		return Inventory{}, fmt.Errorf("parse inventory: %w", err)
	}
	if len(meta.Undecoded()) > 0 {
		return Inventory{}, fmt.Errorf("unknown inventory keys: %v", meta.Undecoded())
	}
	if err := inv.Validate(); err != nil {
		return Inventory{}, err
	}
	return inv, nil
}

// Validate checks inventory schema, OS/arch targets, and private-network Hub URL policy.
func (inv Inventory) Validate() error {
	if inv.InventoryVersion != CurrentInventoryVersion {
		return fmt.Errorf("unsupported inventory_version %d (expected %d)", inv.InventoryVersion, CurrentInventoryVersion)
	}
	parsed, err := url.Parse(strings.TrimSpace(inv.Hub.URL))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return fmt.Errorf("hub.url must be a valid https:// URL, got %q", inv.Hub.URL)
	}
	if err := security.ValidatePrivateTargetHost(parsed.Hostname()); err != nil {
		return fmt.Errorf("hub.url violates no-public-internet policy: %w", err)
	}
	if len(inv.Hosts) == 0 {
		return errors.New("inventory must contain at least one [[hosts]] entry")
	}
	for i, h := range inv.Hosts {
		if strings.TrimSpace(h.SSHHost) == "" {
			return fmt.Errorf("hosts[%d]: ssh_host is required", i)
		}
		if h.OS != "linux" && h.OS != "darwin" && h.OS != "windows" {
			return fmt.Errorf("hosts[%d] (%s): unsupported os %q", i, h.SSHHost, h.OS)
		}
		if h.Arch != "amd64" && h.Arch != "arm64" {
			return fmt.Errorf("hosts[%d] (%s): unsupported arch %q", i, h.SSHHost, h.Arch)
		}
		if h.Shell != "posix" && h.Shell != "powershell" {
			return fmt.Errorf("hosts[%d] (%s): unsupported shell %q", i, h.SSHHost, h.Shell)
		}
	}
	return nil
}

// RemoteConfigPath returns the target host's canonical client.toml location matching Go's os.UserConfigDir.
func RemoteConfigPath(targetOS string) string {
	switch targetOS {
	case "windows":
		return `$env:APPDATA\agentx\client.toml`
	case "darwin":
		return `$HOME/Library/Application Support/agentx/client.toml`
	default:
		return `$HOME/.config/agentx/client.toml`
	}
}

// RenderClientTOML encodes a validated ClientConfig into TOML bytes.
func RenderClientTOML(cfg config.ClientConfig) ([]byte, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := toml.NewEncoder(&b).Encode(cfg); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// BuildTargetBinary cross-compiles a static pure-Go agentx binary for goos/goarch and returns its path and SHA-256.
func BuildTargetBinary(ctx context.Context, repoRoot, goos, goarch, outDir string) (binPath, shaHex string, err error) {
	if err := os.MkdirAll(outDir, buildOutputDirMode); err != nil {
		return "", "", err
	}
	ext := ""
	if goos == "windows" {
		ext = ".exe"
	}
	binPath = filepath.Join(outDir, fmt.Sprintf("agentx_%s_%s%s", goos, goarch, ext))
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", binPath, "./cmd/agentx")
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+goos, "GOARCH="+goarch)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", "", fmt.Errorf("cross-compile %s/%s: %w (%s)", goos, goarch, err, strings.TrimSpace(string(out)))
	}
	shaHex, err = fileSHA256(binPath)
	if err != nil {
		return "", "", err
	}
	return binPath, shaHex, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Options controls fleet deployment mode.
type Options struct {
	RepoRoot  string
	Rollback  bool
	Uninstall bool
	OnlyHosts map[string]struct{}
}

// Run executes install, rollback, or uninstall across all selected hosts in inv.
func Run(ctx context.Context, inv Inventory, adminAPI *client.Client, opts Options) ([]HostResult, error) {
	if err := inv.Validate(); err != nil {
		return nil, err
	}

	buildDir, err := os.MkdirTemp("", "agentx-deploy-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(buildDir) }()

	type builtArtifact struct {
		path   string
		sha256 string
	}
	cache := make(map[string]builtArtifact)
	results := make([]HostResult, 0, len(inv.Hosts))

	for _, host := range inv.Hosts {
		if len(opts.OnlyHosts) > 0 {
			if _, wanted := opts.OnlyHosts[host.SSHHost]; !wanted {
				continue
			}
		}

		res := HostResult{SSHHost: host.SSHHost, OS: host.OS, Arch: host.Arch}
		switch {
		case opts.Uninstall:
			if err := uninstallHost(ctx, host); err != nil {
				res.Status = "failed"
				res.Error = err.Error()
			} else {
				res.Status = "uninstalled"
			}
		case opts.Rollback:
			if err := rollbackHost(ctx, host); err != nil {
				res.Status = "failed"
				res.Error = err.Error()
			} else {
				res.Status = "rolled_back"
				res.HealthOK = true
			}
		default:
			key := host.OS + "/" + host.Arch
			art, ok := cache[key]
			if !ok {
				p, sum, bErr := BuildTargetBinary(ctx, opts.RepoRoot, host.OS, host.Arch, buildDir)
				if bErr != nil {
					res.Status = "failed"
					res.Error = bErr.Error()
					results = append(results, res)
					continue
				}
				art = builtArtifact{path: p, sha256: sum}
				cache[key] = art
			}

			projSlug := strings.TrimSpace(host.Project)
			if projSlug == "" {
				projSlug = strings.TrimSpace(inv.Hub.DefaultProject)
			}
			if projSlug == "" {
				projSlug = "general"
			}
			_, _ = adminAPI.CreateProject(ctx, projSlug, "Auto-created during fleet deployment")

			// Probe SSH reachability BEFORE enrolling an agent so unreachable hosts don't leave stale tokens.
			if err := probeSSH(ctx, host); err != nil {
				res.Status = "unreachable"
				res.Error = err.Error()
				results = append(results, res)
				continue
			}

			enrolled, err := adminAPI.EnrollAgent(ctx, projSlug, host.AgentName, host.Provider, "", host.SSHHost)
			if err != nil {
				res.Status = "failed"
				res.Error = fmt.Sprintf("enroll agent: %v", err)
				results = append(results, res)
				continue
			}
			clientCfg := config.ClientConfig{
				ConfigVersion: config.CurrentConfigVersion,
				HubURL:        inv.Hub.URL,
				CASHA256:      enrolled.CASHA256,
				Token:         enrolled.Token,
				AgentID:       enrolled.Agent.ID,
				Handle:        enrolled.Agent.Handle,
				DisplayName:   enrolled.Agent.DisplayName,
				ProjectSlug:   enrolled.Agent.ProjectSlug,
				Role:          enrolled.Agent.Role,
			}
			cfgBytes, err := RenderClientTOML(clientCfg)
			if err != nil {
				res.Status = "failed"
				res.Error = err.Error()
				results = append(results, res)
				continue
			}

			if err := installHost(ctx, host, art.path, art.sha256, cfgBytes); err != nil {
				res.Status = "failed"
				res.Error = err.Error()
			} else {
				res.Status = "installed"
				res.DisplayName = enrolled.Agent.DisplayName
				res.Handle = enrolled.Agent.Handle
				res.HealthOK = true
			}
		}
		results = append(results, res)
	}
	return results, nil
}

func sshArgs(host string) []string {
	return []string{
		"-o", "BatchMode=yes",
		"-o", fmt.Sprintf("ConnectTimeout=%d", sshConnectTimeoutSec),
		"-o", "StrictHostKeyChecking=accept-new",
		host,
	}
}

func runSSH(ctx context.Context, host, remoteCmd string) (string, error) {
	tctx, cancel := context.WithTimeout(ctx, remoteCommandTimeout)
	defer cancel()
	args := append(sshArgs(host), remoteCmd)
	// #nosec G204 -- ssh binary invoked with explicit argument list and operator inventory host.
	cmd := exec.CommandContext(tctx, "ssh", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return strings.TrimSpace(string(out)), fmt.Errorf("ssh %s: %w (%s)", host, err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func runSCP(ctx context.Context, localPath, remoteSpec string) error {
	tctx, cancel := context.WithTimeout(ctx, remoteCommandTimeout)
	defer cancel()
	args := []string{
		"-o", "BatchMode=yes",
		"-o", fmt.Sprintf("ConnectTimeout=%d", sshConnectTimeoutSec),
		"-o", "StrictHostKeyChecking=accept-new",
		localPath,
		remoteSpec,
	}
	// #nosec G204 -- scp invoked with explicit argv slice.
	cmd := exec.CommandContext(tctx, "scp", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("scp -> %s: %w (%s)", remoteSpec, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func probeSSH(ctx context.Context, host HostTarget) error {
	probeCmd := "echo agentx-ok"
	if host.Shell == "powershell" {
		probeCmd = "Write-Output 'agentx-ok'"
	}
	out, err := runSSH(ctx, host.SSHHost, probeCmd)
	if err != nil {
		return err
	}
	if !strings.Contains(out, "agentx-ok") {
		return fmt.Errorf("unexpected SSH probe output: %q", out)
	}
	return nil
}

func installHost(ctx context.Context, host HostTarget, localBin, expectedSHA string, cfgBytes []byte) error {
	cfgB64 := base64.StdEncoding.EncodeToString(cfgBytes)
	if host.Shell == "powershell" {
		return installHostPowerShell(ctx, host, localBin, expectedSHA, cfgB64)
	}
	return installHostPOSIX(ctx, host, localBin, expectedSHA, cfgB64)
}

func installHostPOSIX(ctx context.Context, host HostTarget, localBin, expectedSHA, cfgB64 string) error {
	cfgPath := RemoteConfigPath(host.OS)
	if _, err := runSSH(ctx, host.SSHHost, fmt.Sprintf(`mkdir -p "$HOME/.local/bin" "$(dirname "%s")" && chmod 700 "$(dirname "%s")"`, cfgPath, cfgPath)); err != nil {
		return err
	}
	if err := runSCP(ctx, localBin, host.SSHHost+":.local/bin/agentx.new"); err != nil {
		return err
	}
	verifyAndSwap := fmt.Sprintf(`set -e
NEW="$HOME/.local/bin/agentx.new"
BIN="$HOME/.local/bin/agentx"
if command -v sha256sum >/dev/null 2>&1; then
  GOT="$(sha256sum "$NEW" | awk '{print $1}')"
else
  GOT="$(shasum -a 256 "$NEW" | awk '{print $1}')"
fi
if [ "$GOT" != "%s" ]; then
  rm -f "$NEW"
  echo "SHA256 mismatch: got $GOT expected %s" >&2
  exit 1
fi
if [ -f "$BIN" ]; then cp "$BIN" "$BIN.bak"; fi
mv "$NEW" "$BIN"
chmod 755 "$BIN"
CFG="%s"
printf '%%s' '%s' | base64 -d > "$CFG" 2>/dev/null || printf '%%s' '%s' | base64 -D > "$CFG"
chmod 600 "$CFG"
"$BIN" health
"$BIN" whoami
`, expectedSHA, expectedSHA, cfgPath, cfgB64, cfgB64)
	_, err := runSSH(ctx, host.SSHHost, verifyAndSwap)
	return err
}

func installHostPowerShell(ctx context.Context, host HostTarget, localBin, expectedSHA, cfgB64 string) error {
	prep := `$binDir = Join-Path $env:LOCALAPPDATA 'agentx\bin'; $cfgDir = Join-Path $env:APPDATA 'agentx'; New-Item -ItemType Directory -Force -Path $binDir, $cfgDir | Out-Null`
	if _, err := runSSH(ctx, host.SSHHost, prep); err != nil {
		return err
	}
	// Resolve remote relative path under user profile for scp cleanly.
	if err := runSCP(ctx, localBin, host.SSHHost+":AppData/Local/agentx/bin/agentx.exe.new"); err != nil {
		return err
	}
	script := fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$binDir = Join-Path $env:LOCALAPPDATA 'agentx\bin'
$newBin = Join-Path $binDir 'agentx.exe.new'
$bin = Join-Path $binDir 'agentx.exe'
$bak = Join-Path $binDir 'agentx.exe.bak'
$got = (Get-FileHash -Path $newBin -Algorithm SHA256).Hash.ToLowerInvariant()
if ($got -ne '%s') { Remove-Item -Force $newBin; throw "SHA256 mismatch: $got" }
if (Test-Path $bin) { Copy-Item -Force $bin $bak }
Move-Item -Force $newBin $bin
$cfgDir = Join-Path $env:APPDATA 'agentx'
$cfgPath = Join-Path $cfgDir 'client.toml'
[System.IO.File]::WriteAllBytes($cfgPath, [System.Convert]::FromBase64String('%s'))
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($userPath -notlike "*$binDir*") {
  [Environment]::SetEnvironmentVariable('Path', ($userPath.TrimEnd(';') + ';' + $binDir), 'User')
}
& $bin health
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $bin whoami
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
`, expectedSHA, cfgB64)
	_, err := runSSH(ctx, host.SSHHost, encodePowerShellCommand(script))
	return err
}

func rollbackHost(ctx context.Context, host HostTarget) error {
	if host.Shell == "powershell" {
		script := `$ErrorActionPreference = 'Stop'
$bin = Join-Path $env:LOCALAPPDATA 'agentx\bin\agentx.exe'
$bak = Join-Path $env:LOCALAPPDATA 'agentx\bin\agentx.exe.bak'
if (-not (Test-Path $bak)) { throw 'No backup binary found to roll back' }
Move-Item -Force $bak $bin
& $bin health
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }`
		_, err := runSSH(ctx, host.SSHHost, encodePowerShellCommand(script))
		return err
	}
	cmd := `set -e
BIN="$HOME/.local/bin/agentx"
if [ ! -f "$BIN.bak" ]; then echo "No backup binary found" >&2; exit 1; fi
mv "$BIN.bak" "$BIN"
chmod 755 "$BIN"
"$BIN" health`
	_, err := runSSH(ctx, host.SSHHost, cmd)
	return err
}

func uninstallHost(ctx context.Context, host HostTarget) error {
	if host.Shell == "powershell" {
		script := `$ErrorActionPreference = 'Stop'
$binDir = Join-Path $env:LOCALAPPDATA 'agentx'
$cfgDir = Join-Path $env:APPDATA 'agentx'
if (Test-Path $binDir) { Remove-Item -Recurse -Force $binDir }
if (Test-Path $cfgDir) { Remove-Item -Recurse -Force $cfgDir }`
		_, err := runSSH(ctx, host.SSHHost, encodePowerShellCommand(script))
		return err
	}
	cfgPath := RemoteConfigPath(host.OS)
	cmd := fmt.Sprintf(`rm -f "$HOME/.local/bin/agentx" "$HOME/.local/bin/agentx.bak" "$HOME/.local/bin/agentx.new" "%s"`, cfgPath)
	_, err := runSSH(ctx, host.SSHHost, cmd)
	return err
}

func encodePowerShellCommand(script string) string {
	// PowerShell -EncodedCommand expects UTF-16LE base64, avoiding all remote quoting issues.
	utf16 := make([]byte, 0, len(script)*2)
	for _, r := range script {
		utf16 = append(utf16, byte(r), byte(r>>8))
	}
	return "powershell -NoProfile -NonInteractive -EncodedCommand " + base64.StdEncoding.EncodeToString(utf16)
}
