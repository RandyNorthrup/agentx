package service

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	WindowsTaskName  = "AgentXHub"
	MacOSLaunchLabel = "com.agentx.hub"
	LinuxUnitName    = "agentx-hub.service"
	serviceFileMode  = 0o644
	serviceDirMode   = 0o755
)

// RenderSystemdUnit generates a hardened user-scoped systemd unit for the AgentX Hub.
func RenderSystemdUnit(binPath, bindAddr, dataDir string) string {
	return fmt.Sprintf(`[Unit]
Description=AgentX Local LAN Multi-Agent Hub
After=network-online.target

[Service]
Type=simple
ExecStart="%s" hub serve --bind "%s" --data-dir "%s"
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=default.target
`, binPath, bindAddr, dataDir)
}

// RenderLaunchdPlist generates a macOS LaunchAgent plist for the AgentX Hub.
func RenderLaunchdPlist(binPath, bindAddr, dataDir, logPath string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>hub</string>
    <string>serve</string>
    <string>--bind</string>
    <string>%s</string>
    <string>--data-dir</string>
    <string>%s</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>%s</string>
  <key>StandardErrorPath</key>
  <string>%s</string>
</dict>
</plist>
`, xmlEscape(MacOSLaunchLabel), xmlEscape(binPath), xmlEscape(bindAddr), xmlEscape(dataDir), xmlEscape(logPath), xmlEscape(logPath))
}

// RenderWindowsTaskXML generates a Windows Task Scheduler definition with logon autostart and auto-restart.
func RenderWindowsTaskXML(binPath, bindAddr, dataDir string) string {
	args := fmt.Sprintf(`hub serve --bind "%s" --data-dir "%s"`, bindAddr, dataDir)
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>AgentX Local LAN Multi-Agent Hub (No Public Internet)</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>%s</Command>
      <Arguments>%s</Arguments>
    </Exec>
  </Actions>
</Task>
`, xmlEscape(binPath), xmlEscape(args))
}

// InstallHubAutostart registers and starts the Hub autostart service for the current OS.
func InstallHubAutostart(binPath, bindAddr, dataDir string) (string, error) {
	if strings.TrimSpace(binPath) == "" || strings.TrimSpace(bindAddr) == "" || strings.TrimSpace(dataDir) == "" {
		return "", errors.New("binPath, bindAddr, and dataDir are required")
	}
	absBin, err := filepath.Abs(binPath)
	if err != nil {
		return "", err
	}
	absData, err := filepath.Abs(dataDir)
	if err != nil {
		return "", err
	}

	switch runtime.GOOS {
	case "windows":
		return installWindowsTask(absBin, bindAddr, absData)
	case "darwin":
		return installLaunchd(absBin, bindAddr, absData)
	default:
		return installSystemd(absBin, bindAddr, absData)
	}
}

// UninstallHubAutostart removes the Hub autostart service for the current OS.
func UninstallHubAutostart() error {
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("schtasks.exe", "/End", "/TN", WindowsTaskName).Run()
		out, err := exec.Command("schtasks.exe", "/Delete", "/TN", WindowsTaskName, "/F").CombinedOutput()
		if err != nil && !strings.Contains(strings.ToLower(string(out)), "cannot find") {
			return fmt.Errorf("delete scheduled task: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return nil
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		plistPath := filepath.Join(home, "Library", "LaunchAgents", MacOSLaunchLabel+".plist")
		_ = exec.Command("launchctl", "unload", plistPath).Run()
		if err := os.Remove(plistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	default:
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		unitPath := filepath.Join(home, ".config", "systemd", "user", LinuxUnitName)
		_ = exec.Command("systemctl", "--user", "disable", "--now", LinuxUnitName).Run()
		if err := os.Remove(unitPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
		return nil
	}
}

func installWindowsTask(binPath, bindAddr, dataDir string) (string, error) {
	xmlText := RenderWindowsTaskXML(binPath, bindAddr, dataDir)
	tmpFile, err := os.CreateTemp("", "agentx-task-*.xml")
	if err != nil {
		return "", err
	}
	tmpPath := tmpFile.Name()
	defer func() { _ = os.Remove(tmpPath) }()

	// Windows schtasks /XML expects UTF-16LE with BOM or UTF-8 matching declaration.
	if _, err := tmpFile.WriteString(strings.Replace(xmlText, `encoding="UTF-16"`, `encoding="UTF-8"`, 1)); err != nil {
		_ = tmpFile.Close()
		return "", err
	}
	if err := tmpFile.Close(); err != nil {
		return "", err
	}

	out, err := exec.Command("schtasks.exe", "/Create", "/TN", WindowsTaskName, "/XML", tmpPath, "/F").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("register scheduled task: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	runOut, runErr := exec.Command("schtasks.exe", "/Run", "/TN", WindowsTaskName).CombinedOutput()
	if runErr != nil {
		return "", fmt.Errorf("start scheduled task: %w (%s)", runErr, strings.TrimSpace(string(runOut)))
	}
	return fmt.Sprintf("Windows Scheduled Task %q installed and started", WindowsTaskName), nil
}

func installLaunchd(binPath, bindAddr, dataDir string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, "Library", "LaunchAgents")
	if err := os.MkdirAll(dir, serviceDirMode); err != nil {
		return "", err
	}
	logPath := filepath.Join(home, "Library", "Logs", "agentx-hub.log")
	plistPath := filepath.Join(dir, MacOSLaunchLabel+".plist")
	if err := os.WriteFile(plistPath, []byte(RenderLaunchdPlist(binPath, bindAddr, dataDir, logPath)), serviceFileMode); err != nil {
		return "", err
	}
	_ = exec.Command("launchctl", "unload", plistPath).Run()
	if out, err := exec.Command("launchctl", "load", "-w", plistPath).CombinedOutput(); err != nil {
		return "", fmt.Errorf("launchctl load: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return fmt.Sprintf("macOS LaunchAgent installed at %s", plistPath), nil
}

func installSystemd(binPath, bindAddr, dataDir string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".config", "systemd", "user")
	if err := os.MkdirAll(dir, serviceDirMode); err != nil {
		return "", err
	}
	unitPath := filepath.Join(dir, LinuxUnitName)
	if err := os.WriteFile(unitPath, []byte(RenderSystemdUnit(binPath, bindAddr, dataDir)), serviceFileMode); err != nil {
		return "", err
	}
	if out, err := exec.Command("systemctl", "--user", "daemon-reload").CombinedOutput(); err != nil {
		return "", fmt.Errorf("systemctl daemon-reload: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("systemctl", "--user", "enable", "--now", LinuxUnitName).CombinedOutput(); err != nil {
		return "", fmt.Errorf("systemctl enable: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return fmt.Sprintf("Linux systemd user service installed at %s", unitPath), nil
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}
