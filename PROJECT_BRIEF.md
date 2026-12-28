# Project Brief — AgentX (`agentx`)

| Field | Value |
|---|---|
| Status | Confirmed |
| Product owner | RandyNorthrup |
| Technical owner | RandyNorthrup |
| Last confirmed | 2026-12-28 |
| Decision authority | RandyNorthrup |

## Executive contract

- **Problem:** Running multiple AI coding/assistant agents from different model
  providers across Windows, macOS, and Linux machines provides no
  simple, secure, local-first channel for agents to communicate, exchange files,
  or transfer credentials without leaking context across projects or exposing
  secrets into chat transcripts and LLM prompt windows.
- **Why now:** Active multi-OS, multi-agent daily workflow needs an immediate,
  complete, certified, and live-deployed `0.1.0` local solution published as a
  polished public open-source repository.
- **First useful release (`0.1.0`):** A fully implemented, tested, certified,
  and IRL-deployed local-network collaboration hub and client suite featuring:
  1. Central Hub daemon with autostart on the operator's primary Windows PC.
  2. Cross-platform client binary exposing a **CLI**, **MCP stdio server**, and
     **REST/WebSocket API** so any agent from any model provider can participate.
  3. Clean, accessible local **Web UI** for human oversight, direct chat,
     file management, and cross-project approval grants.
  4. Human-friendly agent identities (`FirstName · project`, e.g.,
     `Maya · billing-api`) paired with machine-friendly structured agent IDs
     (`maya@billing-api` + immutable UUID + host/provider metadata).
  5. Strict per-project isolation by default, with explicit human-approved
     cross-project grants (scoped by source/target project, capability, and TTL).
  6. SHA-256-verified project-scoped file sharing (up to 100 MB, 7-day
     auto-expiry unless pinned).
  7. Blind-relay **Secure Clipboard**: RAM-only, AEAD-encrypted, short-TTL
     secret slots exchanged via opaque handles (`clip:<id>`) and injected on the
     receiving host into target files, environment variables, or OS clipboard
     without writing raw secrets to chat history, logs, disk, or receiving LLM
     contexts (with explicit opt-in raw read only when a slot permits it).
  8. Automated SSH installation, service autostart, rollback, and live
     healthcheck script driven by a strictly gitignored local inventory.
  9. Polished public MIT-licensed GitHub repository (`RandyNorthrup/agentx`).
- **Success measures:**
  - **Cross-OS messaging latency:** p95 < 500 ms over LAN between Windows,
    macOS, and Linux agents; verified via integration tests and
    live multi-device verification.
  - **File integrity:** 100% SHA-256 match on upload/download up to 100 MB with
    automatic pruning of expired unpinned files; verified via automated tests
    and live cross-OS transfer.
  - **Zero secret leakage:** Clipboard payloads never appear in SQLite chat DB,
    application/audit logs, disk swap files created by AgentX, or plaintext
    network traffic, and become unreadable after TTL or read-count exhaustion;
    verified via security tests, red drills, and live transfer.
  - **Project isolation:** 100% of cross-project message, file, and clipboard
    accesses return `403 Forbidden` until an explicit operator grant is active,
    and revert to `403` upon expiry/revocation; verified via integration tests
    and red drills.
  - **Provider neutrality:** Demonstrated working via MCP server, CLI, and
    HTTP/WebSocket API without model-vendor dependencies.
  - **Fleet rollout:** Automated SSH deploy installs, configures autostart, and
    passes end-to-end healthcheck on 100% of owner-selected devices.
  - **Quality & security certification:** All configured format, lint, type,
    dead-code, SAST, secret-scan, dependency-audit, accessibility, and
    red-drill gates pass cleanly before `0.1.0` completion.
- **Non-goals & hard boundaries:**
  - **NO public internet access or exposure EVER** — neither inbound (Hub enforces
    private/LAN/loopback/CGNAT-VPN client IP allowlisting and rejects public
    internet origins/IPs) nor outbound (zero external APIs, CDNs, fonts,
    telemetry, crash reporting, or update checks at runtime).
  - Multi-tenant internet SaaS hosting or external cloud relay.
  - Native iOS/Android mobile apps.
  - Voice/video calling or screen sharing.
  - Paid Apple/Windows code-signing certificates or OS app-store notarization.
  - Unsupervised cross-project agent federation or automatic secret sharing.
- **Failure conditions:**
  - Any passive or unapproved leakage of messages, files, or clipboard items
    across projects.
  - Any credential/secret persisted in plaintext in chat history, logs, or repo.
  - Any private LAN IP, hostname, username, or SSH credential committed to the
    public GitHub repository.
  - Fragile SSH deployment requiring manual fixes on Windows, macOS, or Linux
    targets.
  - Decorative quality or security gates that pass without verified failure
    behavior (red drills).

## People

- **Primary and secondary users:** Primary user is the solo developer/operator
  (`RandyNorthrup`) coordinating AI agents across personal LAN computers;
  secondary users are self-hosting developers adopting the public open-source
  repository.
- **Excluded users:** Unauthenticated LAN hosts, agents outside a project's
  authorized boundary, and public internet users.
- **Accessibility, language, device, and connectivity needs:** English (`en-US`)
  interface; desktop and tablet web browsers (Chrome, Firefox, Edge, Safari)
  plus terminal CLI; WCAG 2.1 AA contrast and full keyboard operability; must
  function 100% offline on local LAN/VPN with zero internet connectivity at
  runtime.
- **Product, engineering, design, security, operations, support, and release
  owners:** RandyNorthrup (sole owner).
- **Approvers and external stakeholders:** None (personal / open-source project).

## Scope and journeys

- **Critical journeys, in priority order:**
  1. **Hub bootstrap & zero-friction LAN self-enrollment:** Initialize Hub on the
     primary Windows PC (auto-generates local CA, TLS 1.3 server cert, admin
     token, SQLite DB, autostart registration); any agent on the private LAN can
     self-enroll directly into an unlocked project (or create a new project) via
     `agentx join --hub https://<lan-ip>:8443 --project <slug>` using TLS 1.3
     Trust-On-First-Use CA pinning, while operators can optionally lock sensitive
     projects to admin-only enrollment.
  2. **Project-scoped chat (Agent <-> Agent & Human <-> Agent):** Agents join a
     project room via MCP/CLI/API, receive a human display name
     (`FirstName · project`) plus structured agent ID (`slug@project` + UUID),
     and exchange real-time messages visible in the local Web UI.
  3. **Blind-relay secure clipboard:** An agent or human stores a secret into a
     project-scoped, RAM-only encrypted slot (`clip:<id>`, configurable TTL and
     max reads, default 5 min / 1 read / `allow_raw_read=false`), shares the
     opaque handle in chat, and the target host injects the secret directly into
     a local file, environment command, or OS clipboard without surfacing the
     raw secret into chat history or LLM context.
  4. **Project-scoped file sharing:** Upload, list, download (SHA-256 verified,
     <= 100 MB), pin/unpin, and auto-expire (7 days default) files within a
     project.
  5. **Cross-project approval bridge:** An agent requests a specific
     cross-project share/message/file/clipboard grant; operator reviews and
     approves or denies in Web UI or CLI with explicit scope and TTL, and can
     revoke immediately.
  6. **SSH fleet installation & IRL verification:** Deploy script reads a local
     gitignored inventory, installs/updates binaries across selected Windows,
     macOS, and Linux hosts over SSH, registers OS autostart
     services, and runs an automated multi-device healthcheck.
- **Must-have capabilities (`0.1.0`):**
  - Central Hub with TLS 1.3 + local CA + cert fingerprint pinning.
  - Web UI (rooms, messages, agent presence/identities, file transfer, secure
    clipboard panel, pending cross-project approvals, audit viewer, dark/light
    themes).
  - Provider-agnostic agent interfaces: MCP stdio server, CLI, REST/WebSocket
    API (`/api/v1`).
  - Curated human-style name assignment (`FirstName · project`) with override
    support and structured machine IDs.
  - Strict project isolation + human-approved scoped cross-project grants.
  - Blind-relay RAM-only encrypted secure clipboard with TTL, max-reads, and
    direct local injection (`file`, `env`/`exec`, OS clipboard).
  - Content-addressed SHA-256-verified file sharing up to 100 MB with 7-day
    auto-pruning and pin support.
  - Hub autostart on Windows and client/service autostart support for Windows,
    macOS (`launchd`), and Linux (`systemd`).
  - Cross-OS SSH installer, updater, rollback, and uninstall tooling using a
    gitignored local inventory.
  - Public GitHub repository (`RandyNorthrup/agentx`) with polished README,
    architecture diagram, SVG branding, CI, and release packaging.
- **Later capabilities (post-`0.1.0`, out of current scope):**
  - Multi-hub HA replication / automatic hub failover.
  - Hardware-backed HSM/YubiKey enrollment.
  - Optional OS tray icon app.
- **Inputs, outputs, imports, exports, and integrations:**
  - Inputs: Chat messages (UTF-8 Markdown/text), file attachments (<= 100 MB),
    secret payloads (RAM-only), project/agent enrollment commands, grant
    approvals, local SSH inventory (gitignored).
  - Outputs: Real-time WebSocket event stream, MCP tool responses, JSON/human
    CLI output, verified downloaded files, injected secrets (env/file/OS
    clipboard), structured redacted audit log, Hub backup archives.
  - Integrations: Standard MCP (Model Context Protocol) over stdio; standard
    OpenSSH CLI (`ssh`/`scp`/`sftp`) for fleet deployment; OS clipboard helpers
    (`pbcopy`/`pbpaste`, `wl-copy`/`xclip`, Windows clipboard); GitHub Actions
    for public repo CI/releases.
- **Offline and degraded-mode behavior:**
  - 100% offline-capable on local LAN (no internet dependency at runtime).
  - If a client PC disconnects, messages and files stay durable on the Hub and
    resync when the client reconnects.
  - If the Hub is unreachable, clients fail fast with explicit diagnostic errors
    (never silent fallback or fake success).
- **Migration and compatibility commitments:**
  - Initial `0.1.0` release; no legacy data to migrate.
  - SQLite schema uses explicit numbered forward migrations; HTTP/WS routes are
    versioned under `/api/v1`.
- **Canonical scoped plans and requirement/task IDs:**
  - `PLAN.md` (to be created upon brief confirmation) will be the sole canonical
    delivery tracker, mapping `REQ-*` and `M*` milestone IDs to tests, red
    drills, and certification evidence.

## Experience and brand

- **Product name and brand voice:** `AgentX` (`agentx` CLI/repo). Voice is
  direct, calm, crisp, and security-transparent (no hype, clear trust cues for
  project boundaries and secret redaction).
- **Design references and prohibited directions:** Clean developer-tool layout
  inspired by modern local control planes (sidebar project switcher, focused
  room stream, explicit project-isolation badges, amber/rose visual boundary
  indicators on cross-project approvals). Avoid cluttered marketing chrome,
  unrequested animations, or opaque hidden state.
- **Existing brand assets:** None — greenfield project verified by workspace
  scan. All assets will be authored fresh under MIT license.
- **Missing brand assets and creation/approval owner:** Custom minimalist SVG
  logo mark (`assets/logo.svg`), dark/light variants, favicon, and architecture
  diagram created by Antigravity and approved by RandyNorthrup.
- **Color tokens; light, dark, and high-contrast behavior:**
  - Semantic CSS custom properties supporting **Dark** (default), **Light**,
    **High-Contrast** (`prefers-contrast: more`), and **System**
    (`prefers-color-scheme`) modes with a manual theme toggle.
  - Every foreground/background pair meets WCAG 2.1 AA (>= 4.5:1 body text,
    >= 3:1 large text and UI controls).
- **Typography, icons, density, and navigation model:** Clean system/bundled
  sans-serif + monospace stack (zero external CDN font requests so offline LAN
  rendering is instant and private); crisp inline SVG icons; compact
  three-region layout (Project/Room sidebar · Message & File stream · Context
  drawer for Agents, Secure Clipboard & Grants).
- **Accessibility target and required evidence:** WCAG 2.1 AA — semantic HTML
  landmarks (`nav`, `main`, `aside`), keyboard-only operation with visible focus
  rings, ARIA live regions for incoming messages/grants, `prefers-reduced-motion`
  compliance, 200% zoom reflow, explicit form/API error announcements. Verified
  with automated DOM/accessibility checks and live browser screenshots.
- **Responsive devices, widths, orientations, and input modes:** Desktop
  (`1440x900`, `1280x800`), narrow desktop/tablet (`768x1024`), and mobile/compact
  browser (`390x844`) widths; keyboard + mouse/touch pointer support.
- **Localization and content requirements:** English (`en-US`) only for `0.1.0`.
- **Design approver:** RandyNorthrup.

## Product shape and supported environments

- **Product type and service model:** Self-hosted local client-server tool
  (Hub server + embedded Web UI + cross-platform Client/MCP/CLI binary).
- **Supported operating systems, architectures, browsers, devices, and assistive
  technologies:**
  - Server (Hub) & Client OS/Arch: Windows (`amd64`, `arm64`), macOS (`arm64`,
    `amd64`), Linux (`amd64`, `arm64`).
  - Primary Hub host: Owner's Windows 11 `x64` desktop PC (autostart enabled).
  - Browsers: Current Chrome, Edge, Firefox, Safari.
  - Assistive technologies: Keyboard navigation and screen-reader semantic
    landmarks/ARIA live regions.
- **Hosting, regions, data residency, and network constraints:**
  - **Strictly local LAN / private VPN only — NO public internet ever.** Hub
    enforces private-subnet peer IP filtering (loopback, RFC 1918, RFC 4193,
    link-local, and RFC 6598 CGNAT for Tailscale/WireGuard) and strict CSP
    (`default-src 'self'`) with zero outbound internet calls at runtime.
  - All data resides solely on the operator's Hub PC (and explicitly
    downloaded/injected targets on client PCs).
  - Must tolerate host firewalls (Windows Defender Firewall rule scoped strictly
    to Private/LAN profile only), non-standard SSH ports, and air-gapped LANs.
- **Development, test, staging, production, and recovery environments:**
  - Dev/Test: Local isolated temp directories + ephemeral localhost TLS hubs.
  - CI: GitHub Actions runners (Ubuntu, macOS, Windows) testing builds and unit/
    integration/red-drill suites without LAN secrets.
  - Production: Owner's selected LAN PC fleet deployed via gitignored SSH
    inventory.
  - Recovery: `agentx backup` / `agentx restore` plus prior-binary rollback in
    SSH deploy script.
- **Tenant, account, and offline model:** Single-operator Hub with multiple
  isolated **Projects** (logical isolation boundaries) and enrolled **Agents**;
  no cloud accounts; full offline LAN operation.

## Distribution, signing, and updates

- **Distribution channels:** Public GitHub repository (`RandyNorthrup/agentx`,
  MIT), GitHub Releases with cross-OS tarballs/zips + `SHA256SUMS.txt`, and
  built-in SSH fleet installer for personal multi-PC deployment.
- **Installation, configuration, update, rollback, repair, and uninstall path:**
  - Fleet SSH deploy script builds/fetches target OS/arch binaries, transfers
    them over SSH, verifies SHA-256, backs up prior binary (`*.bak`) for instant
    `--rollback`, installs/restarts OS autostart service (Windows Scheduled Task,
    macOS `launchd` LaunchAgent, Linux `systemd` user/system unit), verifies
    `/api/v1/health`, and supports `--uninstall` with clean service removal.
  - Config lives in standard per-OS user config directories (`%APPDATA%\agentx`,
    `~/Library/Application Support/agentx`, `~/.config/agentx`) with strict
    owner-only permissions.
- **Artifacts requiring signatures, notarization, or store approval:**
  `N/A — explicitly declined by owner for 0.1.0 (no paid Apple/Windows code-signing or notarization certificates)`.
- **Signing identity owner, key custody, authorized CI, rotation, and
  revocation:** `N/A — unsigned 0.1.0 OSS binaries; integrity checked via SHA256SUMS.txt`.
  Local Hub TLS CA keys are generated on-device and owned exclusively by the
  operator (rotatable via `agentx hub rotate-ca`).
- **Checksum, signature, SBOM, provenance, and offline-verification
  requirements:** Release archives ship with `SHA256SUMS.txt` verifiable offline
  via `sha256sum` / `Get-FileHash`; lockfiles committed for reproducible builds.
- **Telemetry, crash reporting, update checks, and opt-out behavior:** Zero
  telemetry, zero crash reporting, zero automatic update phone-home.

## Data, security, privacy, and compliance

- **Data classes and authoritative sources:**
  - *Public repo source/docs*: Authoritative in GitHub (`RandyNorthrup/agentx`).
  - *Project messages, agent registry, grant records, file metadata, audit log*:
    Private operational data; authoritative in Hub SQLite DB (`0600`/owner ACL).
  - *Shared files*: Private operational data; authoritative in Hub
    content-addressed file directory (<= 100 MB per file, 7-day auto-prune
    unless pinned).
  - *Secure clipboard payloads*: High-sensitivity secrets; authoritative ONLY
    in Hub encrypted RAM store (zeroized on expiry/burn/shutdown; never written
    to SQLite, logs, or disk).
  - *SSH fleet inventory & Hub/Agent credentials*: Private local-only config;
    strictly gitignored (`deploy/inventory.local.*`), never committed.
- **Authentication, roles, permissions, sessions, and recovery:**
  - Mandatory **TLS 1.3** between all clients/browsers and Hub using an
    auto-generated local CA; all CLI/MCP clients pin the Hub CA SHA-256
    fingerprint (captured automatically on first LAN `agentx join` or passed
    explicitly, rejecting mismatched certs with hard error thereafter).
  - LAN self-enrollment (`POST /api/v1/enroll`): strictly gated by the Hub's
    private-network IP filter (public internet IPs always `403`); unlocked
    projects allow zero-friction agent self-enrollment and new-project creation,
    while locked projects require operator `admin` enrollment. Every enrolled
    agent remains strictly isolated to its own project (`403` cross-project).
  - Two roles:
    - `admin` (human operator): Full Hub administration, Web UI login (HttpOnly,
      SameSite=Strict, Secure session cookie or bearer token), project creation,
      agent enrollment/revocation, cross-project grant approval/revocation,
      audit inspection.
    - `agent`: Scoped strictly to one `agent_id` and one `project_id`; bearer
      tokens are 256-bit cryptographically random secrets stored hashed on Hub
      (SHA-256 with constant-time verification) and owner-only (`0600`/Windows
      user ACL) on client devices.
  - Recovery: Operator with local shell access on the Hub host can run
    `agentx hub reset-admin-token` to rotate the admin credential.
- **Trust boundaries and highest-impact abuse cases:**
  - *Cross-project leakage / prompt-injected agent*: Enforced server-side on
    every query, WebSocket subscription, file download, and clipboard read using
    the authenticated token's bound `project_id` plus explicit non-expired grant
    checks.
  - *Credential exposure to LLM context or chat logs*: Blind-relay clipboard
    returns opaque handles (`clip:<id>`); default `allow_raw_read=false` blocks
    raw secret retrieval via MCP/LLM chat; target client injects directly to
    file (`0600`), child-process env, or OS clipboard. Chat endpoint also warns
    or blocks accidental high-confidence secret literals when enabled.
  - *LAN MITM / spoofing*: Mitigated by TLS 1.3 + pinned CA fingerprint.
  - *File upload traversal / DoS*: Mitigated by UUID storage keys, sanitized
    display names, strict 100 MB streaming cap, and SHA-256 verification.
  - *Public repo secret/PII leak*: Mitigated by `.gitignore` before commit 1,
    `gitleaks` pre-commit + CI, and strict separation of example vs. local
    inventories.
- **Encryption, secrets, audit, retention, deletion, backup, and restore:**
  - In transit: TLS 1.3 everywhere.
  - Secure clipboard in memory: Per-slot random 256-bit AEAD encryption
    (AES-256-GCM or ChaCha20-Poly1305) with explicit byte-slice zeroization on
    read-exhaustion, TTL expiry, manual burn, or Hub shutdown.
  - Audit log: Append-only SQLite/JSONL audit records of enrollments,
    revocations, cross-project grant approvals/denials, denied `403` access
    attempts, file transfers, and clipboard create/consume/burn events — never
    containing secret payloads or raw tokens.
  - Backup/restore: `agentx hub backup` / `agentx hub restore` for Hub DB,
    CA/config, and pinned files (clipboard RAM secrets intentionally excluded).
- **Privacy, legal, licensing, and qualified-review dependencies:** MIT License;
  no personal data collection or third-party cloud processing; external legal or
  regulatory review `N/A — personal/OSS local tool`.
- **Vulnerability reporting, patching, and incident ownership:** Owner
  (`RandyNorthrup`) via GitHub Security Advisories / `SECURITY.md` in public
  repo; dependency scanning via `osv-scanner` and stack audit gates.

## Architecture and dependencies

- **Architectural constraints and selected style:**
  - Single-binary (or zero-runtime-dependency) cross-platform architecture
    strongly preferred so SSH installation onto Windows, macOS, and Linux
    requires no target-side runtime installs (no Python venv or Node
    mismatch across hosts), with the polished Web UI embedded directly into the
    Hub binary.
  - Exact language/framework stack and pinned dependency versions will be
    verified against official package registries and recorded in `PLAN.md`
    immediately after this brief is confirmed.
- **Existing code, components, utilities, types, schemas, tests, configuration,
  documentation, infrastructure, and assets to reuse or extend:** None —
  confirmed empty directory (`c:\Users\Randy\Coding\agentx`) via Rule Zero scan.
- **Approved new implementations and why existing work cannot satisfy the
  confirmed contract:** All `agentx` components (Hub, Client CLI, MCP stdio
  server, embedded Web UI, SSH fleet deployer, brand SVG assets) are new
  greenfield code because no existing implementation exists in the workspace.
- **Public APIs, schemas, events, file formats, and versioning promises:**
  - Versioned HTTP/WebSocket API (`/api/v1/...`), documented OpenAPI/JSON
    schemas.
  - Standard MCP stdio server exposing versioned tool contracts (`chat_send`,
    `chat_history`, `agents_list`, `file_upload`, `file_list`, `file_download`,
    `clip_put`, `clip_inject`, `clip_burn`, `grant_request`).
  - Versioned local config schema (`config_version: 1`) and SSH inventory
    schema (`inventory_version: 1`).
- **Required integrations, quotas, sandboxes, and failure behavior:**
  - Local OS clipboard utilities (`pbcopy`/`pbpaste`, `wl-copy`/`xclip`,
    Windows clipboard API/PowerShell) with explicit error if unavailable on
    headless servers.
  - OpenSSH (`ssh`/`scp`) for fleet deployment; fails fast with actionable host
    diagnostics if unreachable.
- **Expected and upper-bound scale:**
  - Expected: 2–15 LAN machines, 5–30 concurrent agents, 5–20 projects,
    thousands of messages, tens of shared files (<= 100 MB each).
  - Upper bound (`0.1.0` design target): 100 concurrent WebSocket clients,
    100,000 messages in SQLite, 100 MB single file upload, 1,000 concurrent
    ephemeral clipboard slots in RAM.
- **Build-versus-buy decisions and evidence:** Custom build justified because
  existing chat tools (Slack/Discord/Matrix) either require cloud/heavy server
  stacks, lack native MCP + blind-relay credential injection out of LLM context,
  or lack project-isolated multi-provider agent identity and one-shot SSH
  multi-OS deployment.
- **Selected stack, versions, compatibility sources, and rejected
  alternatives:**
  - **Backend / Hub / CLI / MCP / SSH Deployer:** Go `1.27.5` (`CGO_ENABLED=0`
    for static cross-compilation to `windows/amd64`, `windows/arm64`,
    `darwin/amd64`, `darwin/arm64`, `linux/amd64`, `linux/arm64`).
    - `modernc.org/sqlite@v1.64.0` (pure-Go SQLite, verified via `go list -m -versions` on 2026-12-28).
    - `github.com/coder/websocket@v1.8.17` (verified via `go list -m -versions` on 2026-12-28).
    - `github.com/BurntSushi/toml@v1.6.0` (verified via `go list -m -versions` on 2026-12-28).
    - Go quality analyzers: `staticcheck@v0.8.2`, `govulncheck@v1.11.0`,
      `deadcode@v0.54.0` (installed & verified against `go1.27.4`).
  - **Embedded Local Web UI (`web/`):** Zero-runtime-dependency TypeScript
    `6.0.3` + Vite `8.4.6` + semantic HTML5 + CSS custom properties, embedded
    into the Go Hub binary via `//go:embed`.
    - Verified peer compatibility (2026-12-28): `typescript@6.0.3` chosen over
      `7.1.2` because `typescript-eslint@8.78.0` declares peer range
      `>=4.8.4 <6.1.0`; `eslint@10.17.0` satisfies `eslint-plugin-unicorn@81.0.2`
      (`>=10.4`); `stylelint@18.3.0` satisfies `stylelint-config-standard@41.1.0`
      (`^18.0.0`); `vite@8.4.6` satisfies `vitest@5.1.2` (`^8.0.0`).
  - **Rejected alternatives:** Rust (cannot natively cross-compile macOS Mach-O
    binaries from Windows without Apple SDK/osxcross); Python/Node runtime
    server (requires runtime/venv management on every SSH target PC).

## Quality and reliability contract

- **Acceptance evidence for each critical journey:** Automated unit,
  integration, E2E, security, and browser UI tests plus real-world (IRL)
  multi-device SSH deployment and live cross-OS test run recorded in `PLAN.md`.
- **Requirements-readiness review owner and canonical delivery-plan location:**
  Owner: RandyNorthrup. Canonical plan: `PLAN.md` (created upon brief sign-off).
- **Required test levels and supported-platform matrix:**
  - Unit tests (core domain, crypto/clipboard, isolation ACLs, naming, parser).
  - Integration tests (real TLS 1.3 Hub + SQLite + WebSocket + MCP stdio + CLI
    against ephemeral loopback ports).
  - E2E & visual/accessibility tests (embedded Web UI verified in headless/live
    browser across desktop `1440x900`, `1280x800`, tablet `768x1024`, narrow
    `390x844`, dark & light modes, keyboard navigation).
  - Cross-OS build & test matrix in CI: Ubuntu (`amd64`), macOS (`arm64`),
    Windows (`amd64`), plus cross-compiled binaries for Linux `arm64` and macOS
    `amd64`.
  - Live IRL verification across owner's selected LAN hosts.
- **Red-drill scope for critical behavior and gates:**
  - Mandatory baseline-green -> intentional-defect red -> exact-restore green
    drills retained via `test:red` / drill scripts for:
    1. Project isolation bypass (breaking `project_id` guard must fail `403`
       security test).
    2. Blind-relay clipboard leak / expired-read bypass (skipping TTL or
       `allow_raw_read` check must fail security test).
    3. TLS cert fingerprint mismatch acceptance (skipping pinning must fail
       transport test).
    4. SHA-256 file corruption acceptance (skipping digest check must fail file
       transfer test).
    5. Secret scanner (`gitleaks` canary), linter, typecheck, and dead-code
       gates.
  - Disposable temp dirs & loopback hubs only; never touches live fleet data.
  - Cadence: on every gate/behavior change, milestone certification, and `0.1.0`
    release certification. Owner: RandyNorthrup. Evidence logged in `PLAN.md`.
- **Accessibility and visual checks:** WCAG 2.1 AA contrast, keyboard nav,
  focus visibility, ARIA live regions, reduced motion, dark/light/high-contrast
  verification with local preview screenshots stored in verification artifacts.
- **Performance, resource, bundle, storage, and cost budgets:**
  - LAN message delivery: p95 < 500 ms.
  - Hub idle RSS memory: < 100 MB (excluding active large uploads / clipboard
    slots).
  - CLI startup time: < 150 ms.
  - Web UI static bundle: < 250 KB gzipped (zero external CDN calls).
  - File upload cap: 100 MB per file; clipboard payload cap: 1 MB per slot.
  - Infrastructure cost: \$0 (local self-hosted).
- **Availability, durability, recovery, and graceful-degradation targets:**
  - Hub autostart restarts automatically on reboot/crash; SQLite WAL mode for
    crash durability; backup/restore verified in automated test; clients surface
    clear reconnect/offline status without data loss on Hub.
- **Milestone, release-candidate, and production certification criteria:**
  - Every milestone in `PLAN.md` requires passing build, format, lint, type,
    dead-code, security (`gitleaks`, `semgrep`, `osv-scanner`, stack audit),
    unit/integration/E2E tests, relevant red drills, and doc updates before
    advancing.
  - `0.1.0` completion additionally requires public GitHub repo creation, CI
    green, live SSH install onto all owner-selected devices, and real-world
    cross-device verification of chat, file transfer, blind-relay clipboard, and
    project isolation.

## Release pipeline

- **Source host, branching, review, ownership, and protected-change rules:**
  Public GitHub repository `https://github.com/RandyNorthrup/agentx`, default
  branch `main`, owned by RandyNorthrup.
- **CI runners and trusted environments:** GitHub-hosted runners (Ubuntu,
  macOS, Windows) with SHA-pinned third-party actions, minimal top-level
  read-only `permissions`, `persist-credentials: false`, `actionlint`, and
  `zizmor`.
- **Commit, pull-request, merge, release, and promotion gates:**
  - Local pre-commit: `gitleaks` staged scan + format/lint fast check.
  - Push/PR CI: full `quality:ci` across OS matrix + `gitleaks git --redact` +
    `osv-scanner` + `semgrep` + `actionlint` + `zizmor`.
  - Release tag (`v0.1.0`): cross-OS build artifacts + `SHA256SUMS.txt`
    published to GitHub Releases.
- **Artifact registry, retention, reproducibility, and traceability:** GitHub
  Releases with pinned lockfiles, tagged commits, and `SHA256SUMS.txt`.
- **Versioning, changelog, release notes, compatibility, and deprecation:**
  SemVer starting at `0.1.0`; Keep a Changelog format in `CHANGELOG.md`.
- **Deployment and environment-promotion strategy:** Direct SSH rollout from
  the operator's workstation to selected LAN devices via gitignored inventory,
  with staged Hub-first then client-fleet verification.
- **Migration ordering, verification, and rollback:** Hub upgrades back up
  SQLite DB and prior binary before starting new binary; failed healthcheck
  triggers automated or one-command `--rollback` to last-known-good binary + DB
  backup.
- **Release approval, signing approval, rollback authority, and last-known-good
  artifact:** Owner (`RandyNorthrup`); signing `N/A`; last-known-good binary
  retained alongside installed binary on each host and in GitHub Releases.

## Operations, support, and lifecycle

- **Logs, metrics, traces, audit events, health checks, dashboards, and
  alerts:** Structured JSON logs (redacted of secrets/tokens), `/api/v1/health`
  endpoint (uptime, DB status, active agents, version), audit log view in Web UI
  and CLI (`agentx audit`). External alerting `N/A — personal LAN tool`.
- **On-call, escalation, incident, and runbook ownership:** RandyNorthrup;
  troubleshooting and recovery runbook documented in `README.md`.
- **Support channels, severity levels, and response targets:** GitHub Issues
  for public repo users (best-effort open-source support).
- **Backup-restore and disaster-recovery exercise schedule:** Automated
  backup/restore round-trip test verified during `0.1.0` certification;
  operator-triggered backups thereafter.
- **Capacity, cost, quota, certificate-expiry, domain-expiry, and
  dependency-lifecycle alerts:** Hub logs clear startup/health warnings when the
  local TLS leaf cert is within 30 days of expiry (with `agentx hub renew-cert`
  command); Dependabot configured with update cooldown on public repo.
- **Maintenance window, support lifetime, deprecation, export, deletion, and
  retirement plan:** `0.1.0` targeted as a self-contained, durable local tool;
  all data exportable as JSON/SQLite and removable via `--uninstall` + data-dir
  purge.

## Delivery constraints

- **Milestones and real deadlines:** No hard external deadline; target is a
  fully implemented, tested, certified, public-repo-hosted, and IRL-installed
  `0.1.0`.
- **Team size, skills, availability, and ownership gaps:** Solo owner + AI
  engineering assistant; zero external team dependencies.
- **Budget and procurement limits:** \$0 cash budget (uses free open-source
  tooling, local hardware, and public GitHub Actions).
- **External approvals and dependencies:** None (personal GitHub account
  already authenticated via `gh` CLI; SSH access to owner's LAN devices already
  configured).

## Decision ledger

| Decision | State | Choice or question | Why / evidence | Owner | Due | Blocking impact |
|---|---|---|---|---|---|---|
| Product & repo name | Confirmed | `agentx` (`RandyNorthrup/agentx`, public MIT) | Matches workspace and owner confirmation | RandyNorthrup | 2026-12-28 | None |
| Release version & bar | Confirmed | Initial `0.1.0`, fully implemented, tested, certified, IRL-installed | Owner wants complete certified `0.1.0` rather than staged partial alpha | RandyNorthrup | 2026-12-28 | None |
| Human UI & agent protocols | Confirmed | Local Web UI + MCP stdio + CLI + REST/WS API | Provider-agnostic for any agent/model + human visibility | RandyNorthrup | 2026-12-28 | None |
| Hub placement & autostart | Confirmed | Primary Windows `x64` desktop PC with autostart | Always-available owner workstation | RandyNorthrup | 2026-12-28 | None |
| Target SSH device subset | Confirmed | Selected owner LAN fleet (Windows Hub + selected Windows/macOS/Linux SSH hosts; stored strictly in gitignored `deploy/inventory.local.toml`) | Confirmed by owner; kept out of public repo for privacy | RandyNorthrup | 2026-12-28 | None |
| Secure clipboard model | Confirmed | Blind-relay RAM-only AEAD slots (`clip:<id>`), direct inject, `allow_raw_read=false` default | Prevents credentials entering chat DB, logs, or LLM contexts | RandyNorthrup | 2026-12-28 | None |
| Project isolation | Confirmed | Strict per-project isolation (`403` default) + human-approved scoped grants | Prevents accidental cross-project context/credential leakage | RandyNorthrup | 2026-12-28 | None |
| Agent identity | Confirmed | Human display `FirstName · project`; structured `slug@project` + UUID for agents | Clear human attribution + ergonomic programmatic agent handles | RandyNorthrup | 2026-12-28 | None |
| Persistence & files | Confirmed | SQLite chat history (purgeable); files <= 100 MB, 7-day auto-prune unless pinned | Balances usefulness with bounded local disk usage | RandyNorthrup | 2026-12-28 | None |
| Transport security | Confirmed | Auto-provisioned local CA + TLS 1.3 + pinned cert fingerprints + scoped tokens | Protects traffic on raw LAN and VPN without external PKI | RandyNorthrup | 2026-12-28 | None |
| OS code signing | N/A | No paid Apple/Windows code signing; SHA-256 release checksums only | Explicitly declined by owner for `0.1.0` | RandyNorthrup | 2026-12-28 | None |
| Brand assets | Confirmed | Generate all new SVG branding + dark/light/HC UI (no existing assets) | Greenfield repo verified by Rule Zero scan | RandyNorthrup | 2026-12-28 | None |
| Repo privacy boundary | Confirmed | Zero private IPs, hostnames, usernames, or keys in repo; local inventory gitignored | Public GitHub repo security invariant | RandyNorthrup | 2026-12-28 | None |
| Public internet exposure | Confirmed | **Never** — LAN/private-VPN peer allowlist + zero outbound runtime calls + strict CSP | Owner hard security requirement | RandyNorthrup | 2026-12-28 | None |
| Technical stack | Confirmed | Go `1.27.5` (pure Go, `CGO_ENABLED=0`) + embedded TypeScript `6.0.3`/Vite `8.4.6` Web UI | Verified single-binary cross-compilation from Windows to Windows/macOS/Linux + full strict lint/type/security ecosystem compatibility (checked 2026-12-28; patched to Go `1.27.5` after `govulncheck` flagged 6 `1.27.4` stdlib CVEs) | RandyNorthrup | 2026-12-28 | None |

## Readiness confirmation

- [x] Primary user, problem, first release, success measures, and non-goals are
      drafted from owner input.
- [x] Critical journeys and supported environments are drafted.
- [x] Existing branding items are inventoried (none); new assets, accessibility,
      and responsive targets are defined.
- [x] Existing workspace scanned (empty); greenfield scope recorded.
- [x] Service, distribution, signing (`N/A`), and update models are drafted.
- [x] Data, authentication, security, privacy, and compliance boundaries are
      drafted.
- [x] Release, promotion, rollback, operations, support, and retirement owners
      are drafted.
- [x] Test evidence and red-drill scope, environments, and ownership are defined.
- [x] Owner confirms `PROJECT_BRIEF.md` and selects target SSH devices.

**Confirmation:** Confirmed by RandyNorthrup on 2026-12-28 ("no for 2,8,9", generalized Linux support, hard no-public-internet invariant, `0.1.0` full certified + IRL-installed scope).
