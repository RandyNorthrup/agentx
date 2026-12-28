package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestHubConfigRejectsPublicBind(t *testing.T) {
	cfg := HubConfig{
		Bind:              "8.8.8.8:8443",
		DataDir:           t.TempDir(),
		ClipDefaultTTL:    DefaultHubConfigForTest().ClipDefaultTTL,
		ClipMaxTTL:        DefaultHubConfigForTest().ClipMaxTTL,
		FileMaxBytes:      DefaultHubConfigForTest().FileMaxBytes,
		FileRetentionDays: DefaultHubConfigForTest().FileRetentionDays,
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected public bind address to be rejected")
	}
}

func DefaultHubConfigForTest() HubConfig {
	cfg, _ := DefaultHubConfig()
	return cfg
}

func TestClientConfigSaveLoadAndRejectPublicHost(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.toml")
	validHash := strings.Repeat("a", 64)

	cfg := ClientConfig{
		ConfigVersion: CurrentConfigVersion,
		HubURL:        "https://10.0.0.15:8443",
		CASHA256:      validHash,
		Token:         "agx_agt_test_token_value",
		AgentID:       "agent-1",
		Handle:        "maya@demo",
		DisplayName:   "Maya · demo",
		ProjectSlug:   "demo",
		Role:          "agent",
	}
	if err := SaveClientConfig(path, cfg); err != nil {
		t.Fatalf("save failed: %v", err)
	}
	loaded, err := LoadClientConfig(path)
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if loaded.HubURL != cfg.HubURL || loaded.CASHA256 != cfg.CASHA256 || loaded.DisplayName != cfg.DisplayName {
		t.Fatalf("round-trip mismatch: %+v vs %+v", loaded, cfg)
	}

	// Reject public internet target URLs.
	publicCfg := cfg
	publicCfg.HubURL = "https://1.1.1.1:8443"
	if err := publicCfg.Validate(); err == nil {
		t.Fatal("expected public hub_url to be rejected")
	}

	// Reject plain HTTP.
	httpCfg := cfg
	httpCfg.HubURL = "http://127.0.0.1:8443"
	if err := httpCfg.Validate(); err == nil {
		t.Fatal("expected plain http hub_url to be rejected")
	}
}
