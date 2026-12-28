package deploy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RandyNorthrup/agentx/internal/config"
)

func TestInventoryValidationAndRejectsPublicHubURL(t *testing.T) {
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "inv.toml")
	goodTOML := `
inventory_version = 1

[hub]
url = "https://10.0.0.5:8443"
bind = "10.0.0.5:8443"
default_project = "general"

[[hosts]]
ssh_host = "box-linux"
os = "linux"
arch = "amd64"
shell = "posix"
project = "general"
`
	if err := os.WriteFile(goodPath, []byte(goodTOML), 0o600); err != nil {
		t.Fatalf("write inv: %v", err)
	}
	inv, err := LoadInventory(goodPath)
	if err != nil {
		t.Fatalf("LoadInventory good: %v", err)
	}
	if len(inv.Hosts) != 1 || inv.Hosts[0].SSHHost != "box-linux" {
		t.Fatalf("unexpected inventory: %+v", inv)
	}

	// Reject public internet hub URL.
	badPath := filepath.Join(dir, "bad.toml")
	badTOML := strings.Replace(goodTOML, "10.0.0.5", "8.8.8.8", 1)
	if err := os.WriteFile(badPath, []byte(badTOML), 0o600); err != nil {
		t.Fatalf("write bad inv: %v", err)
	}
	if _, err := LoadInventory(badPath); err == nil {
		t.Fatal("expected public hub URL in inventory to be rejected")
	}

	// Verify config paths and TOML rendering.
	if RemoteConfigPath("darwin") != "$HOME/Library/Application Support/agentx/client.toml" {
		t.Fatalf("unexpected macOS config path: %s", RemoteConfigPath("darwin"))
	}
	rendered, err := RenderClientTOML(config.ClientConfig{
		ConfigVersion: config.CurrentConfigVersion,
		HubURL:        "https://10.0.0.5:8443",
		CASHA256:      strings.Repeat("b", 64),
		Token:         "agx_agt_demo",
	})
	if err != nil || !strings.Contains(string(rendered), "ca_sha256") {
		t.Fatalf("RenderClientTOML failed: %v (%s)", err, rendered)
	}
}
