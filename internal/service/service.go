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
	WindowsRunRegKey = `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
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
		_ = exec.Command("powershell.exe", "-NoProfile", "-Command",
			`Get-CimInstance Win32_Process -Filter "Name='agentx.exe'" | Where-Object { $_.CommandLine -like '*hub serve*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }`).Run()
		out, err := exec.Command("reg.exe", "delete", WindowsRunRegKey, "/v", WindowsTaskName, "/f").CombinedOutput()
		if err != nil && !strings.Contains(strings.ToLower(string(out)), "unable to find") {
			return fmt.Errorf("remove windows autostart registry key: %w (%s)", err, strings.TrimSpace(string(out)))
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

// RenderWindowsAutostartCommand builds the non-elevated HKCU Run logon launcher command.
func RenderWindowsAutostartCommand(binPath, bindAddr, dataDir string) string {
	return fmt.Sprintf(`powershell.exe -NoProfile -WindowStyle Hidden -Command "Start-Process -FilePath '%s' -ArgumentList 'hub','serve','--bind','%s','--data-dir','%s' -WindowStyle Hidden"`,
		strings.ReplaceAll(binPath, "'", "''"),
		strings.ReplaceAll(bindAddr, "'", "''"),
		strings.ReplaceAll(dataDir, "'", "''"))
}

func installWindowsTask(binPath, bindAddr, dataDir string) (string, error) {
	// Register per-user logon autostart in HKCU Run (works cleanly without UAC elevation).
	runCmd := RenderWindowsAutostartCommand(binPath, bindAddr, dataDir)
	out, err := exec.Command("reg.exe", "add", WindowsRunRegKey, "/v", WindowsTaskName, "/t", "REG_SZ", "/d", runCmd, "/f").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("register windows autostart key: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	// Stop any prior hub serve process and launch the updated hub fully detached via WMI.
	cmdLine := fmt.Sprintf(`"%s" hub serve --bind "%s" --data-dir "%s"`, binPath, bindAddr, dataDir)
	startScript := fmt.Sprintf(
		`Get-CimInstance Win32_Process -Filter "Name='agentx.exe'" | Where-Object { $_.CommandLine -like '*hub serve*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }; Start-Sleep -Milliseconds 300; $null = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = '%s' }`,
		strings.ReplaceAll(cmdLine, "'", "''"))
	if startOut, startErr := exec.Command("powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command", startScript).CombinedOutput(); startErr != nil {
		return "", fmt.Errorf("start windows hub background process: %w (%s)", startErr, strings.TrimSpace(string(startOut)))
	}
	return fmt.Sprintf("Windows user autostart (%s\\%s) registered and Hub started", WindowsRunRegKey, WindowsTaskName), nil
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
