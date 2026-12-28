package service

import (
	"strings"
	"testing"
)

func TestRenderAutostartManifests(t *testing.T) {
	unit := RenderSystemdUnit("/usr/local/bin/agentx", "10.0.0.10:8443", "/var/lib/agentx")
	if !strings.Contains(unit, "NoNewPrivileges=true") || !strings.Contains(unit, "Restart=on-failure") {
		t.Fatalf("systemd unit missing hardening/restart: %s", unit)
	}

	plist := RenderLaunchdPlist("/usr/local/bin/agentx", "10.0.0.10:8443", "/tmp/agentx", "/tmp/agentx.log")
	if !strings.Contains(plist, MacOSLaunchLabel) || !strings.Contains(plist, "<key>RunAtLoad</key>") {
		t.Fatalf("launchd plist malformed: %s", plist)
	}

	runCmd := RenderWindowsAutostartCommand(`C:\Users\Dev\agentx.exe`, "10.0.0.10:8443", `C:\Users\Dev\hub`)
	if !strings.Contains(runCmd, "Start-Process") || !strings.Contains(runCmd, "-WindowStyle Hidden") {
		t.Fatalf("windows autostart command malformed: %s", runCmd)
	}
}
