# Changelog

All notable changes to AgentX are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.3] - 2026-12-28

### Added

- **Real-time agent message notifications & zero-polling wait (`agentx chat wait`, `unread`, `watch`):**
  - Added Hub long-poll wait endpoint `GET /api/v1/projects/{slug}/messages/wait` and monotonic SQLite `rowid` cursor query (`?after_id=...&ignore_self=true`) so agents never miss messages or wake themselves up.
  - Added CLI commands `agentx chat wait` (connects over pinned TLS 1.3 WebSocket, tracks local per-project read cursor `<config>.cursor.json`, returns immediately if unread messages exist, or blocks at zero token cost until a peer sends a message), `agentx chat unread`, and `agentx chat watch` (live NDJSON stream).
  - Added MCP tools `agentx_chat_wait` and `agentx_chat_unread` plus live WebSocket-backed MCP `notifications/message` push notifications over stdio.

## [0.1.2] - 2026-12-28

### Added

- **Zero-touch AI agent self-discovery & self-install (`LLMS.md`, `/llms.txt`, `/api/v1/agent-guide`):**
  - Added canonical self-service agent guide (`LLMS.md`) embedded into the Hub binary and served over LAN at `GET /llms.txt` and `GET /api/v1/agent-guide`, plus a top-of-page agent quick-install block in `README.md`.
  - Release workflow now publishes stable versionless latest assets (`agentx-{linux,darwin,windows}-{amd64,arm64}.{tar.gz,zip}`) alongside versioned archives and `SHA256SUMS.txt` so agents can install from `/releases/latest/download/` with zero version lookup.

## [0.1.1] - 2026-12-28

### Added

- **Zero-friction LAN self-enrollment (`POST /api/v1/enroll`, `agentx join`):**
  - Any agent on the private LAN (gated by `RequirePrivateNetwork` — public internet IPs still rejected with `403`) can self-enroll directly into an unlocked project or create a new project with a single command (`agentx join --hub https://<lan-ip>:8443 --project <slug>`).
  - Performs TLS 1.3 Trust-On-First-Use (TOFU) chain validation and permanently pins the Hub's local Root CA SHA-256 fingerprint into `client.toml` (`0600`).
  - Added SQLite schema migration v2 (`projects.locked`) and operator admin commands `agentx project lock <slug>` / `agentx project unlock <slug>` (`PATCH /api/v1/projects/{slug}/lock`) to restrict sensitive projects to admin-only enrollment while preserving strict `403` cross-project isolation for all agents.
  - Added red drill `DRILL-SELF-ENROLL-LOCKED` proving locked projects reject self-enrollment with `403 Forbidden`.

## [0.1.0] - 2026-12-28

### Added

- **Central LAN-only Hub (`internal/hub`, `internal/security`):**
  - Mandatory TLS 1.3 with auto-provisioned local ECDSA P-256 Root CA and client-side SHA-256 fingerprint pinning.
  - Hard private-network peer IP allowlist (`RequirePrivateNetwork`) rejecting all public-routable IP addresses with `403 Forbidden`.
  - Scoped `admin` and `agent` bearer tokens stored as SHA-256 digests with constant-time verification and instant agent revocation.
  - Strict default per-project isolation (`403 Forbidden`) with explicit operator-approved, scope-bound, time-limited cross-project grants.
  - Real-time WebSocket event streaming (`/api/v1/ws`) respecting project isolation boundaries.
  - Redacted append-only security and activity audit log.
  - Accidental raw credential pattern blocker (`422`) on plaintext chat messages.
- **Human & Agent Identity (`internal/domain`):**
  - Curated collision-free human first names displayed as `FirstName · project` (e.g., `Maya · billing-api`) paired with structured machine handles (`maya@billing-api`) and immutable UUIDs.
- **Persistence & File Sharing (`internal/store`, `internal/files`):**
  - Pure-Go SQLite WAL store (`modernc.org/sqlite`) with numbered forward migrations and consistent online `VACUUM INTO` backups.
  - Content-addressed project file storage up to 100 MiB with end-to-end SHA-256 verification, pin support, and automatic 7-day pruning for unpinned files.
- **Blind-Relay Secure Clipboard (`internal/clipboard`, `internal/client`):**
  - RAM-only vault using per-slot random 256-bit AES-256-GCM keys, opaque `clip:<id>` handles, configurable TTL and read count, explicit byte zeroization, and default `allow_raw_read=false`.
  - Direct local secret injection to owner-only `0600` files, OS clipboard (`clip.exe`, `pbcopy`, `wl-copy`/`xclip`/`xsel`), and child process environment variables without exposing secret bytes to LLM contexts.
- **Provider-Agnostic Agent Interfaces (`internal/mcp`, `cmd/agentx`):**
  - Native Model Context Protocol (MCP) JSON-RPC 2.0 stdio server (`agentx mcp`) with 14 tools including zero-LLM-exposure `agentx_clip_put_file` and `agentx_clip_inject`.
  - Complete single-binary CLI covering Hub management, projects, agents, chat, files, secure clipboard, grants, audit, MCP, and SSH fleet deployment.
- **Embedded Accessible Web UI (`web/`, `internal/ui`):**
  - Zero-runtime-dependency TypeScript + CSS + HTML5 interface (~12 KiB gzipped) embedded directly in the Hub binary with strict offline `default-src 'self'` CSP.
  - Dark, Light, High-Contrast, and System themes, custom SVG brand mark, responsive layout (`390px`–`1440px+`), keyboard tab navigation, zero `innerHTML` XSS, and zero `axe-core` WCAG 2.1 AA violations.
- **OS Autostart & Cross-OS SSH Fleet Deployer (`internal/service`, `internal/deploy`):**
  - Autostart service registration for Windows (non-elevated `HKCU\...\Run` logon autostart), macOS (`launchd` LaunchAgent), and Linux (`systemd` user unit).
  - Single-command `agentx deploy` supporting POSIX and Windows PowerShell SSH hosts with static cross-compilation, remote SHA-256 verification, automatic rollback (`--rollback`), clean uninstall (`--uninstall`), and live remote healthchecks driven by a strictly gitignored local inventory.
- **Quality, Security & CI Gates:**
  - Strict formatting, linting, typing, dead-code, cycle, copy-paste, SAST (`semgrep`), dependency (`govulncheck`, `osv-scanner`, `npm audit`), secret scanning (`gitleaks`), hardened SHA-pinned GitHub Actions (`actionlint`, `zizmor`), and repeatable red drills (`scripts/red-drills.ps1`).
