# AgentX (`0.1.0`) — Canonical Delivery Plan

- **Product Contract:** [PROJECT_BRIEF.md](PROJECT_BRIEF.md) (Confirmed 2026-12-28)
- **Canonical Project Rules:** [AGENTS.md](AGENTS.md) (Revision 1)
- **Target Release:** `0.1.0` (complete, certified, published publicly on GitHub, and live-installed over SSH)

## Architecture & Rationale

AgentX is engineered as a **single static pure-Go binary** (`CGO_ENABLED=0`) combining the Hub server, embedded Web UI, CLI, MCP stdio server, OS service installer, and SSH fleet deployer.

### Why Go + Zero-Runtime-Dep Embedded TypeScript UI

1. **Zero-friction cross-OS SSH deployment:** A single Windows workstation builds verified static binaries for `windows/amd64`, `windows/arm64`, `darwin/amd64`, `darwin/arm64`, `linux/amd64`, and `linux/arm64` in seconds with zero target-side runtime dependencies (no Python venv, Node version skew, or glibc conflicts across Arch/Ubuntu/macOS/Windows).
2. **Minimal supply-chain surface:** Go stdlib covers TLS 1.3, X.509 local CA generation, AES-256-GCM AEAD encryption, SHA-256 verification, HTTP/JSON, and embedded static UI assets. Only three vetted Go runtime modules are used: `modernc.org/sqlite@v1.64.0`, `github.com/coder/websocket@v1.8.17`, and `github.com/BurntSushi/toml@v1.6.0`.
3. **Strict, accessible, instant offline Web UI:** Built in `web/` with TypeScript `6.0.3` (pinned for `typescript-eslint@8.78.0` peer compatibility `<6.1.0`), Vite `8.4.6`, semantic HTML5, modern CSS tokens, inline SVG iconography, and zero external runtime libraries or network calls. Built assets embed directly into `internal/ui/dist`.

### Version Verification Record (2026-12-28)

| Ecosystem | Package / Tool | Pinned Version | Verification Source |
|---|---|---|---|
| Go | `go` | `1.27.5` | Upgraded from `1.27.4` after `govulncheck` caught 6 Go stdlib CVEs fixed in `1.27.5` |
| Go | `modernc.org/sqlite` | `v1.64.0` | `go list -m -versions modernc.org/sqlite` |
| Go | `github.com/coder/websocket` | `v1.8.17` | `go list -m -versions github.com/coder/websocket` |
| Go | `github.com/BurntSushi/toml` | `v1.6.0` | `go list -m -versions github.com/BurntSushi/toml` |
| Go Tools | `honnef.co/go/tools/cmd/staticcheck` | `v0.8.2` | Installed & verified against `go1.27.4` |
| Go Tools | `golang.org/x/vuln/cmd/govulncheck` | `v1.11.0` | Installed & verified against `go1.27.4` |
| Go Tools | `golang.org/x/tools/cmd/deadcode` | `v0.54.0` | Installed & verified against `go1.27.4` |
| Web | `typescript` | `6.0.3` | Selected over `7.1.2`; satisfies `typescript-eslint@8.78.0` peer `>=4.8.4 <6.1.0` |
| Web | `eslint` / `@eslint/js` / `typescript-eslint` / `eslint-plugin-unicorn` | `10.17.0` / `10.0.1` / `8.78.0` / `81.0.2` | Verified peer ranges via `npm view` |
| Web | `vite` / `vitest` / `@vitest/coverage-v8` / `jsdom` / `axe-core` | `8.4.6` / `5.1.2` / `5.1.2` / `31.3.0` / `4.14.1` | Verified peer ranges via `npm view` |
| Web | `stylelint` / `stylelint-config-standard` | `18.3.0` / `41.1.0` | Verified peer range `^18.0.0` |
| Web | `prettier` / `knip` / `dpdm` / `html-validate` / `jscpd` / `@types/node` | `3.10.3` / `6.59.0` / `5.0.0` / `11.30.0` / `5.5.0` / `24.19.5` | Verified via `npm view` (replaced `htmlhint` which pulled vulnerable `glob`/`minimatch`) |
| Cross-cutting | `gitleaks` / `semgrep` / `osv-scanner` / `actionlint` / `zizmor` | `8.30.1` / `1.180.0` / `2.6.0` / `1.7.12` / `1.25.2` | Local installed binaries |

### Security Assumptions & Accepted Residual Risk

- **Local OS host trust:** A compromised root/admin user on the Hub PC can inspect Hub memory or SQLite DB; AgentX protects inter-machine LAN traffic (TLS 1.3 + pinned CA fingerprint), cross-project isolation, and LLM prompt confidentiality (blind-relay clipboard).
- **Unsigned `0.1.0` binaries:** Explicitly accepted by owner; integrity verified by `SHA256SUMS.txt` during release and SSH deployment.
- **No public internet:** Enforced by Hub peer IP allowlisting (loopback, RFC 1918, RFC 4193, link-local, RFC 6598 CGNAT only), strict CSP (`default-src 'self'`), and zero outbound runtime network calls.
- **Deferred / OS-specific notes:** Go `-race` detector requires CGo/GCC and runs on Linux/macOS CI runners (Windows local machine lacks GCC, recorded explicitly rather than silently skipped). Mutation testing for Go is not available via a mature native tool (per `CODE-QUALITY.md`) and is covered via deterministic red drills (`scripts/red-drills.ps1`).

### Reuse & Duplication Record

Rule Zero scan of `c:\Users\Randy\Coding\agentx` confirmed an empty directory (0 files). All canonical packages listed in the ledger below are newly created greenfield modules with distinct non-overlapping responsibilities.

```quality-ledger
{
  "schema_version": 1,
  "work": {
    "id": "AGENTX-0.1.0",
    "title": "Deliver certified 0.1.0 local multi-OS agent collaboration hub, client, MCP, Web UI, and SSH deployer",
    "scope_revision": 1,
    "brief": "PROJECT_BRIEF.md",
    "brief_reason": null,
    "rules": [
      {
        "path": "AGENTS.md",
        "revision": "1"
      }
    ],
    "inputs": [
      "go.mod",
      "web/package.json",
      "web/tsconfig.json",
      "web/eslint.config.mjs",
      "web/.stylelintrc.json",
      "web/knip.jsonc",
      "PSScriptAnalyzerSettings.psd1"
    ],
    "environment": {
      "platform": "windows",
      "tools": {
        "python": "3.14.10",
        "go": "1.27.5",
        "node": "24.20.0",
        "npm": "11.19.0",
        "staticcheck": "0.8.2",
        "govulncheck": "1.11.0",
        "gitleaks": "8.30.1",
        "semgrep": "1.180.0",
        "osv-scanner": "2.6.0",
        "actionlint": "1.7.12",
        "zizmor": "1.25.2"
      }
    }
  },
  "requirements": [
    {
      "id": "REQ-001",
      "statement": "Enforce private-LAN-only network boundary (no public internet ever), mandatory TLS 1.3 with auto-provisioned local CA and client fingerprint pinning, and scoped admin/agent token authentication.",
      "priority": "critical",
      "acceptance": [
        "AC-001",
        "AC-002"
      ],
      "superseded_by": null
    },
    {
      "id": "REQ-002",
      "statement": "Assign human-readable agent identities (FirstName · project) paired with structured machine IDs (slug@project + UUID) and enforce strict default project isolation (403) with explicit human-approved scoped cross-project grants.",
      "priority": "critical",
      "acceptance": [
        "AC-003",
        "AC-004"
      ],
      "superseded_by": null
    },
    {
      "id": "REQ-003",
      "statement": "Provide persistent SQLite WAL project chat with real-time WebSocket delivery, accidental secret-literal guard, and SHA-256-verified file sharing up to 100 MB with 7-day unpinned expiry and pin support.",
      "priority": "critical",
      "acceptance": [
        "AC-005",
        "AC-006"
      ],
      "superseded_by": null
    },
    {
      "id": "REQ-004",
      "statement": "Provide blind-relay RAM-only AEAD-encrypted Secure Clipboard using opaque handles (clip:<id>), TTL/max-reads limits, byte zeroization, allow_raw_read=false default, and direct local injection to file/env/OS clipboard.",
      "priority": "critical",
      "acceptance": [
        "AC-007"
      ],
      "superseded_by": null
    },
    {
      "id": "REQ-005",
      "statement": "Provide model/provider-agnostic agent interfaces via MCP JSON-RPC 2.0 stdio server, cross-platform CLI, and versioned /api/v1 HTTP/WebSocket API.",
      "priority": "critical",
      "acceptance": [
        "AC-008"
      ],
      "superseded_by": null
    },
    {
      "id": "REQ-006",
      "statement": "Embed a polished, accessible (WCAG 2.1 AA), offline-only Web UI with custom SVG branding, dark/light/high-contrast/system themes, keyboard navigation, responsive layout, and strict CSP.",
      "priority": "critical",
      "acceptance": [
        "AC-009",
        "AC-010"
      ],
      "superseded_by": null
    },
    {
      "id": "REQ-007",
      "statement": "Provide cross-OS autostart service installers (Windows, macOS, Linux), Hub backup/restore, and an SSH fleet deployer with SHA-256 verification, rollback, uninstall, and live multi-device healthcheck using a strictly gitignored local inventory.",
      "priority": "critical",
      "acceptance": [
        "AC-011",
        "AC-012"
      ],
      "superseded_by": null
    },
    {
      "id": "REQ-008",
      "statement": "Configure and verify strict quality, security, CI, and red-drill gates and publish a polished public MIT GitHub repository (RandyNorthrup/agentx) with zero private LAN data.",
      "priority": "critical",
      "acceptance": [
        "AC-013"
      ],
      "superseded_by": null
    }
  ],
  "acceptance": [
    {
      "id": "AC-001",
      "requirement": "REQ-001",
      "given": "A running Hub configured with private-network enforcement",
      "when": "A request arrives from a public-routable IP or a client presents a mismatched CA fingerprint",
      "then": "The Hub rejects public IPs with 403 Forbidden and the pinned client rejects mismatched certificates with a TLS verification error",
      "checks": [
        "behavior",
        "red"
      ],
      "manual_reason": null
    },
    {
      "id": "AC-002",
      "requirement": "REQ-001",
      "given": "A Hub initialized with an admin token and enrolled agent tokens",
      "when": "Unauthenticated requests or non-admin agent tokens call protected or admin-only routes",
      "then": "Unauthenticated calls return 401 and unauthorized role calls return 403 while valid tokens succeed and record redacted audit entries",
      "checks": [
        "behavior",
        "red"
      ],
      "manual_reason": null
    },
    {
      "id": "AC-003",
      "requirement": "REQ-002",
      "given": "Agents enrolled into distinct projects (alpha and beta)",
      "when": "Enrolled without custom names and inspected via human UI/API and agent API",
      "then": "Each receives a collision-free human display name 'FirstName · project' plus structured 'slug@project' handle and UUID",
      "checks": [
        "behavior",
        "red"
      ],
      "manual_reason": null
    },
    {
      "id": "AC-004",
      "requirement": "REQ-002",
      "given": "An agent scoped to project alpha attempting to read/write messages, files, or clipboard slots in project beta",
      "when": "No grant exists, then an operator approves a scoped cross-project grant, then the grant expires or is revoked",
      "then": "Access returns 403 before approval, succeeds only within grant scope while active, and returns 403 immediately after revocation/expiry",
      "checks": [
        "behavior",
        "red"
      ],
      "manual_reason": null
    },
    {
      "id": "AC-005",
      "requirement": "REQ-003",
      "given": "Two agents connected to the same project room over TLS 1.3 and WebSocket",
      "when": "One sends a normal message and another attempts to send a raw credential pattern",
      "then": "Normal messages persist in SQLite WAL and stream to room subscribers under 500 ms while raw credential literals are blocked (422) unless explicitly overridden",
      "checks": [
        "behavior",
        "red"
      ],
      "manual_reason": null
    },
    {
      "id": "AC-006",
      "requirement": "REQ-003",
      "given": "An agent uploading a project file within the 100 MB cap",
      "when": "Another authorized agent downloads it, a corrupt file digest is checked, and expiry cleanup runs",
      "then": "Download matches SHA-256 exactly, corrupt digests fail explicitly, unpinned files older than 7 days prune cleanly, and pinned files survive pruning",
      "checks": [
        "behavior",
        "red"
      ],
      "manual_reason": null
    },
    {
      "id": "AC-007",
      "requirement": "REQ-004",
      "given": "A secret stored via secure clipboard with default allow_raw_read=false, max_reads=1, and TTL",
      "when": "An agent attempts raw read, then injects into a 0600 local file via handle, then retries reading or inspects DB/logs",
      "then": "Raw read is denied (403), blind injection writes exact secret bytes without echoing payload, second read returns 404/410, and zero secret bytes exist in SQLite or logs",
      "checks": [
        "behavior",
        "red"
      ],
      "manual_reason": null
    },
    {
      "id": "AC-008",
      "requirement": "REQ-005",
      "given": "The agentx MCP stdio server and CLI configured against a live loopback Hub",
      "when": "A generic JSON-RPC 2.0 MCP client initializes, lists tools, sends a message, uploads a file, and puts/injects a clipboard handle",
      "then": "All MCP tool calls and equivalent CLI commands execute cleanly with zero model-vendor dependencies",
      "checks": [
        "behavior",
        "red"
      ],
      "manual_reason": null
    },
    {
      "id": "AC-009",
      "requirement": "REQ-006",
      "given": "The built embedded Web UI served by the Hub with strict CSP headers",
      "when": "Automated DOM, interaction, keyboard-navigation, and axe-core accessibility tests run",
      "then": "All UI workflows render safely without XSS, report zero axe-core WCAG AA violations, pass TypeScript/ESLint/Stylelint/HTMLHint/Knip/dpdm gates, and fit under 250 KB gzipped",
      "checks": [
        "behavior",
        "red"
      ],
      "manual_reason": null
    },
    {
      "id": "AC-010",
      "requirement": "REQ-006",
      "given": "The live Hub serving the embedded Web UI locally",
      "when": "Inspected in a real browser across desktop (1440x900, 1280x800), tablet (768x1024), and narrow (390x844) viewports in dark and light modes",
      "then": "Layout, contrast, theme toggle, focus visibility, SVG branding, and interactive chat/files/clipboard/grants views verify cleanly without console or CSP errors",
      "checks": [
        "manual"
      ],
      "manual_reason": "Visual aesthetics, responsive rendering, and real-browser dark/light appearance require live browser screenshot inspection in addition to automated DOM and axe-core tests."
    },
    {
      "id": "AC-011",
      "requirement": "REQ-007",
      "given": "OS autostart service generators, Hub backup/restore, and SSH deployer inventory parser",
      "when": "Unit and integration tests exercise Windows/macOS/Linux service templates, backup/restore round-trip, and POSIX/PowerShell remote command builders",
      "then": "Backup restores exact DB state, service templates validate cleanly, and SSH deploy/rollback/uninstall commands construct verified checksummed operations",
      "checks": [
        "behavior",
        "red"
      ],
      "manual_reason": null
    },
    {
      "id": "AC-012",
      "requirement": "REQ-007",
      "given": "The owner's primary Windows Hub PC and reachable owner-selected Windows, macOS, and Linux SSH devices in gitignored deploy/inventory.local.toml",
      "when": "The Hub is installed with autostart on this PC and agentx deploy installs and verifies the fleet over SSH",
      "then": "Hub runs persistently with autostart on this PC, every reachable selected device installs cleanly, and live cross-OS chat, file transfer, blind-relay clipboard, and 403 project isolation pass end-to-end IRL",
      "checks": [
        "manual"
      ],
      "manual_reason": "Live multi-machine SSH installation and cross-OS physical LAN verification require execution against real hardware outside disposable CI runners."
    },
    {
      "id": "AC-013",
      "requirement": "REQ-008",
      "given": "The complete repository with GitHub Actions workflows, pre-commit config, docs, and red-drill runner",
      "when": "Full quality:ci, red drills (including gitleaks canary), workflow lint/audit (actionlint, zizmor), and public GitHub push run",
      "then": "Every quality, security, and red-drill gate passes with exit 0, zero private IPs/hostnames exist in git history, and RandyNorthrup/agentx CI passes on GitHub",
      "checks": [
        "behavior",
        "red"
      ],
      "manual_reason": null
    }
  ],
  "tasks": [
    {
      "id": "TASK-001",
      "purpose": "Scaffold Go module, strict Web UI toolchain, brand SVG assets, CI workflows, and quality/red-drill runner scripts",
      "acceptance": [
        "AC-013"
      ],
      "depends_on": [],
      "changes": [
        { "path": "go.mod", "action": "create" },
        { "path": "Makefile", "action": "create" },
        { "path": "scripts/quality.ps1", "action": "create" },
        { "path": "scripts/red-drills.ps1", "action": "create" },
        { "path": "web/package.json", "action": "create" },
        { "path": "web/tsconfig.json", "action": "create" },
        { "path": "web/eslint.config.mjs", "action": "create" },
        { "path": "web/.stylelintrc.json", "action": "create" },
        { "path": "web/.htmlvalidate.json", "action": "create" },
        { "path": "web/knip.jsonc", "action": "create" },
        { "path": "web/vite.config.ts", "action": "create" },
        { "path": ".github/workflows/ci.yml", "action": "create" },
        { "path": ".github/workflows/release.yml", "action": "create" },
        { "path": ".github/dependabot.yml", "action": "create" },
        { "path": "assets/logo.svg", "action": "create" },
        { "path": "assets/banner.svg", "action": "create" }
      ],
      "status": "planned",
      "evidence": [],
      "blocker": null,
      "superseded_by": null
    },
    {
      "id": "TASK-002",
      "purpose": "Implement domain models, human naming, config loaders, TLS 1.3 local CA/pinning, private-LAN IP enforcement, and token/secret-guard security package",
      "acceptance": [
        "AC-001",
        "AC-002",
        "AC-003"
      ],
      "depends_on": [
        "TASK-001"
      ],
      "changes": [
        { "path": "internal/domain/models.go", "action": "create" },
        { "path": "internal/domain/names.go", "action": "create" },
        { "path": "internal/domain/domain_test.go", "action": "create" },
        { "path": "internal/config/config.go", "action": "create" },
        { "path": "internal/config/config_test.go", "action": "create" },
        { "path": "internal/security/tls.go", "action": "create" },
        { "path": "internal/security/auth.go", "action": "create" },
        { "path": "internal/security/network.go", "action": "create" },
        { "path": "internal/security/secrets.go", "action": "create" },
        { "path": "internal/security/security_test.go", "action": "create" }
      ],
      "status": "planned",
      "evidence": [],
      "blocker": null,
      "superseded_by": null
    },
    {
      "id": "TASK-003",
      "purpose": "Implement pure-Go SQLite WAL store, content-addressed SHA-256 file store, and RAM-only AEAD blind-relay secure clipboard",
      "acceptance": [
        "AC-005",
        "AC-006",
        "AC-007"
      ],
      "depends_on": [
        "TASK-002"
      ],
      "changes": [
        { "path": "internal/store/sqlite.go", "action": "create" },
        { "path": "internal/store/sqlite_test.go", "action": "create" },
        { "path": "internal/files/files.go", "action": "create" },
        { "path": "internal/files/files_test.go", "action": "create" },
        { "path": "internal/clipboard/vault.go", "action": "create" },
        { "path": "internal/clipboard/vault_test.go", "action": "create" }
      ],
      "status": "planned",
      "evidence": [],
      "blocker": null,
      "superseded_by": null
    },
    {
      "id": "TASK-004",
      "purpose": "Implement TLS 1.3 Hub HTTP/WebSocket API, strict project isolation and cross-project grant enforcement, embedded UI handler, and end-to-end Hub integration tests",
      "acceptance": [
        "AC-001",
        "AC-002",
        "AC-003",
        "AC-004",
        "AC-005",
        "AC-006",
        "AC-007"
      ],
      "depends_on": [
        "TASK-003"
      ],
      "changes": [
        { "path": "internal/ui/ui.go", "action": "create" },
        { "path": "internal/hub/server.go", "action": "create" },
        { "path": "internal/hub/handlers.go", "action": "create" },
        { "path": "internal/hub/ws.go", "action": "create" },
        { "path": "internal/hub/hub_test.go", "action": "create" }
      ],
      "status": "planned",
      "evidence": [],
      "blocker": null,
      "superseded_by": null
    },
    {
      "id": "TASK-005",
      "purpose": "Implement pinned TLS client, blind-relay local secret injector, provider-agnostic MCP stdio server, and complete agentx CLI",
      "acceptance": [
        "AC-007",
        "AC-008"
      ],
      "depends_on": [
        "TASK-004"
      ],
      "changes": [
        { "path": "internal/client/client.go", "action": "create" },
        { "path": "internal/client/inject.go", "action": "create" },
        { "path": "internal/client/client_test.go", "action": "create" },
        { "path": "internal/mcp/server.go", "action": "create" },
        { "path": "internal/mcp/server_test.go", "action": "create" },
        { "path": "cmd/agentx/main.go", "action": "create" },
        { "path": "cmd/agentx/main_test.go", "action": "create" }
      ],
      "status": "planned",
      "evidence": [],
      "blocker": null,
      "superseded_by": null
    },
    {
      "id": "TASK-006",
      "purpose": "Build accessible, offline-only TypeScript/CSS/HTML Web UI with custom SVG branding, themes, Vitest+axe-core suite, and live browser visual verification",
      "acceptance": [
        "AC-009",
        "AC-010"
      ],
      "depends_on": [
        "TASK-004"
      ],
      "changes": [
        { "path": "web/index.html", "action": "create" },
        { "path": "web/src/main.ts", "action": "create" },
        { "path": "web/src/api.ts", "action": "create" },
        { "path": "web/src/state.ts", "action": "create" },
        { "path": "web/src/render.ts", "action": "create" },
        { "path": "web/src/icons.ts", "action": "create" },
        { "path": "web/src/styles.css", "action": "create" },
        { "path": "web/tests/app.test.ts", "action": "create" }
      ],
      "status": "planned",
      "evidence": [],
      "blocker": null,
      "superseded_by": null
    },
    {
      "id": "TASK-007",
      "purpose": "Implement OS autostart service installer (Windows/macOS/Linux), Windows Private Firewall helper, and cross-OS SSH fleet deployer with SHA-256 verification and rollback",
      "acceptance": [
        "AC-011",
        "AC-012"
      ],
      "depends_on": [
        "TASK-005",
        "TASK-006"
      ],
      "changes": [
        { "path": "internal/service/service.go", "action": "create" },
        { "path": "internal/service/service_test.go", "action": "create" },
        { "path": "internal/deploy/deploy.go", "action": "create" },
        { "path": "internal/deploy/deploy_test.go", "action": "create" }
      ],
      "status": "planned",
      "evidence": [],
      "blocker": null,
      "superseded_by": null
    },
    {
      "id": "TASK-008",
      "purpose": "Write verified README.md and CHANGELOG.md, pass full quality:ci and red-drill certification, publish public GitHub repo RandyNorthrup/agentx, and complete live SSH installation and IRL cross-OS verification",
      "acceptance": [
        "AC-012",
        "AC-013"
      ],
      "depends_on": [
        "TASK-007"
      ],
      "changes": [
        { "path": "README.md", "action": "create" },
        { "path": "CHANGELOG.md", "action": "create" }
      ],
      "status": "planned",
      "evidence": [],
      "blocker": null,
      "superseded_by": null
    }
  ],
  "evidence": [],
  "checkpoint": null
}
```
