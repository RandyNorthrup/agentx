package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/RandyNorthrup/agentx/internal/domain"
	"github.com/RandyNorthrup/agentx/internal/security"
)

const (
	CurrentConfigVersion = 1
	ownerFileMode        = 0o600
	ownerDirMode         = 0o700
	defaultHubBind       = "127.0.0.1:8443"
)

// HubConfig defines validated runtime configuration for the central AgentX Hub.
type HubConfig struct {
	Bind                string        `toml:"bind"`
	DataDir             string        `toml:"data_dir"`
	AdvertiseHosts      []string      `toml:"advertise_hosts"`
	ClipDefaultTTL      time.Duration `toml:"clip_default_ttl"`
	ClipMaxTTL          time.Duration `toml:"clip_max_ttl"`
	FileMaxBytes        int64         `toml:"file_max_bytes"`
	FileRetentionDays   int           `toml:"file_retention_days"`
	BlockSecretLiterals bool          `toml:"block_secret_literals"`
}

// ClientConfig stores a client/agent's pinned TLS fingerprint and scoped bearer token.
type ClientConfig struct {
	ConfigVersion int    `toml:"config_version"`
	HubURL        string `toml:"hub_url"`
	CASHA256      string `toml:"ca_sha256"`
	Token         string `toml:"token"`
	AgentID       string `toml:"agent_id"`
	Handle        string `toml:"handle"`
	DisplayName   string `toml:"display_name"`
	ProjectSlug   string `toml:"project_slug"`
	Role          string `toml:"role"`
}

// DefaultBaseDir returns the per-OS owner-scoped directory for AgentX files.
func DefaultBaseDir() (string, error) {
	if envDir := strings.TrimSpace(os.Getenv("AGENTX_DATA_DIR")); envDir != "" {
		return envDir, nil
	}
	cfgRoot, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config dir: %w", err)
	}
	return filepath.Join(cfgRoot, "agentx"), nil
}

// DefaultClientConfigPath returns the default client TOML path.
func DefaultClientConfigPath() (string, error) {
	if explicit := strings.TrimSpace(os.Getenv("AGENTX_CONFIG")); explicit != "" {
		return explicit, nil
	}
	base, err := DefaultBaseDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "client.toml"), nil
}

// DefaultHubConfig builds a validated HubConfig from defaults and environment variables.
func DefaultHubConfig() (HubConfig, error) {
	base, err := DefaultBaseDir()
	if err != nil {
		return HubConfig{}, err
	}
	cfg := HubConfig{
		Bind:                defaultHubBind,
		DataDir:             filepath.Join(base, "hub"),
		ClipDefaultTTL:      domain.DefaultClipboardTTL,
		ClipMaxTTL:          domain.MaxClipboardTTL,
		FileMaxBytes:        domain.MaxFileBytes,
		FileRetentionDays:   domain.DefaultFileRetentionDays,
		BlockSecretLiterals: true,
	}

	if v := strings.TrimSpace(os.Getenv("AGENTX_HUB_BIND")); v != "" {
		cfg.Bind = v
	}
	if v := strings.TrimSpace(os.Getenv("AGENTX_DATA_DIR")); v != "" {
		cfg.DataDir = v
	}
	if v := strings.TrimSpace(os.Getenv("AGENTX_CLIP_DEFAULT_TTL")); v != "" {
		parsed, err := time.ParseDuration(v)
		if err != nil {
			return HubConfig{}, fmt.Errorf("invalid AGENTX_CLIP_DEFAULT_TTL: %w", err)
		}
		cfg.ClipDefaultTTL = parsed
	}
	if v := strings.TrimSpace(os.Getenv("AGENTX_CLIP_MAX_TTL")); v != "" {
		parsed, err := time.ParseDuration(v)
		if err != nil {
			return HubConfig{}, fmt.Errorf("invalid AGENTX_CLIP_MAX_TTL: %w", err)
		}
		cfg.ClipMaxTTL = parsed
	}
	if v := strings.TrimSpace(os.Getenv("AGENTX_FILE_MAX_BYTES")); v != "" {
		parsed, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return HubConfig{}, fmt.Errorf("invalid AGENTX_FILE_MAX_BYTES: %w", err)
		}
		cfg.FileMaxBytes = parsed
	}
	if v := strings.TrimSpace(os.Getenv("AGENTX_FILE_RETENTION_DAYS")); v != "" {
		parsed, err := strconv.Atoi(v)
		if err != nil {
			return HubConfig{}, fmt.Errorf("invalid AGENTX_FILE_RETENTION_DAYS: %w", err)
		}
		cfg.FileRetentionDays = parsed
	}

	if err := cfg.Validate(); err != nil {
		return HubConfig{}, err
	}
	return cfg, nil
}

// Validate enforces all Hub configuration invariants including private-network-only binding.
func (c HubConfig) Validate() error {
	if err := security.ValidatePrivateBindAddress(c.Bind); err != nil {
		return fmt.Errorf("invalid hub bind address: %w", err)
	}
	if strings.TrimSpace(c.DataDir) == "" {
		return errors.New("hub data_dir must not be empty")
	}
	if c.ClipDefaultTTL <= 0 || c.ClipMaxTTL <= 0 || c.ClipDefaultTTL > c.ClipMaxTTL || c.ClipMaxTTL > domain.MaxClipboardTTL {
		return fmt.Errorf("invalid clipboard TTL range (default=%s max=%s limit=%s)", c.ClipDefaultTTL, c.ClipMaxTTL, domain.MaxClipboardTTL)
	}
	if c.FileMaxBytes <= 0 || c.FileMaxBytes > domain.MaxFileBytes {
		return fmt.Errorf("invalid file_max_bytes %d (must be 1..%d)", c.FileMaxBytes, domain.MaxFileBytes)
	}
	if c.FileRetentionDays < 1 || c.FileRetentionDays > 365 {
		return fmt.Errorf("invalid file_retention_days %d (must be 1..365)", c.FileRetentionDays)
	}
	return nil
}

// Validate verifies a ClientConfig targets HTTPS on a private LAN/local host and carries a pinned CA digest.
func (c ClientConfig) Validate() error {
	if c.ConfigVersion != 0 && c.ConfigVersion != CurrentConfigVersion {
		return fmt.Errorf("unsupported config_version %d (expected %d)", c.ConfigVersion, CurrentConfigVersion)
	}
	parsed, err := url.Parse(strings.TrimSpace(c.HubURL))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return fmt.Errorf("hub_url must be a valid https:// URL, got %q", c.HubURL)
	}
	if err := security.ValidatePrivateTargetHost(parsed.Hostname()); err != nil {
		return fmt.Errorf("hub_url rejected by no-public-internet policy: %w", err)
	}
	if !security.IsValidSHA256Hex(c.CASHA256) {
		return errors.New("ca_sha256 must be a 64-character hex SHA-256 fingerprint")
	}
	if strings.TrimSpace(c.Token) == "" {
		return errors.New("client token must not be empty")
	}
	return nil
}

// SaveClientConfig persists a ClientConfig with strict owner-only permissions.
func SaveClientConfig(path string, cfg ClientConfig) error {
	if cfg.ConfigVersion == 0 {
		cfg.ConfigVersion = CurrentConfigVersion
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), ownerDirMode); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	var sb strings.Builder
	if err := toml.NewEncoder(&sb).Encode(cfg); err != nil {
		return fmt.Errorf("encode client config: %w", err)
	}
	if err := os.WriteFile(path, []byte(sb.String()), ownerFileMode); err != nil {
		return fmt.Errorf("write client config: %w", err)
	}
	return nil
}

// LoadClientConfig reads a ClientConfig and applies optional environment overrides.
func LoadClientConfig(path string) (ClientConfig, error) {
	var cfg ClientConfig
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return ClientConfig{}, fmt.Errorf("read client config: %w", err)
		}
		if len(data) > 0 {
			meta, err := toml.Decode(string(data), &cfg)
			if err != nil {
				return ClientConfig{}, fmt.Errorf("parse client config: %w", err)
			}
			if len(meta.Undecoded()) > 0 {
				return ClientConfig{}, fmt.Errorf("unknown keys in client config: %v", meta.Undecoded())
			}
		}
	}
	if v := strings.TrimSpace(os.Getenv("AGENTX_HUB_URL")); v != "" {
		cfg.HubURL = v
	}
	if v := strings.TrimSpace(os.Getenv("AGENTX_CA_SHA256")); v != "" {
		cfg.CASHA256 = strings.ToLower(v)
	}
	if v := strings.TrimSpace(os.Getenv("AGENTX_TOKEN")); v != "" {
		cfg.Token = v
	}
	if cfg.ConfigVersion == 0 {
		cfg.ConfigVersion = CurrentConfigVersion
	}
	if err := cfg.Validate(); err != nil {
		return ClientConfig{}, err
	}
	return cfg, nil
}
