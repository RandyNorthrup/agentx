# AgentX — Canonical Project Rules

**Revision:** `1`  
**Authority:** RandyNorthrup (`PROJECT_BRIEF.md`, confirmed 2026-12-28)  
**Canonical contract:** [PROJECT_BRIEF.md](PROJECT_BRIEF.md) · **Canonical plan:** [PLAN.md](PLAN.md)

Tool-specific adapters (`CLAUDE.md`, `.cursor/rules/agentx.mdc`, `.github/copilot-instructions.md`) point to this file; do not fork or duplicate policy across files.

## 1. Workflow Discipline

1. **Scan -> Reuse/Extend -> Create only when needed.** Before every change, search existing packages, symbols, types, configs, tests, docs, and assets. Extend the canonical implementation instead of creating parallel helpers, alternate configs, or duplicate abstractions.
2. **Preserve contracts.** Update `PROJECT_BRIEF.md` whenever the product contract changes. Keep `PLAN.md` as the sole canonical delivery plan and structured `quality-ledger`.
3. **Truthful documentation.** Keep `README.md` and `CHANGELOG.md` strictly aligned with verified implemented behavior and tested commands. Never claim passing gates that were skipped, missing, or unverified.

## 2. Hard Security & Privacy Invariants

1. **No public internet ever.** Runtime code (Hub, Client, CLI, MCP, Web UI) must NEVER accept connections from public-routable IPs and must NEVER initiate outbound internet requests (no CDNs, remote fonts, telemetry, crash reporting, or update checks).
2. **Public repo privacy boundary.** Never commit private LAN IP addresses, real workstation hostnames, real local usernames, SSH keys, Hub CA keys, bearer tokens, SQLite databases, or `deploy/inventory.local.*`. Only sanitized `*.example.*` templates may be committed.
3. **Strict project isolation.** Server-side authorization enforces `project_id` boundaries on every chat, WebSocket, file, and clipboard route. Cross-project access returns `403 Forbidden` unless an active, unrevoked, unexpired operator-approved grant authorizes the specific capability and direction.
4. **Blind-relay secure clipboard.** Clipboard payloads exist ONLY in Hub RAM encrypted with per-slot AES-256-GCM keys, are zeroized on read-exhaustion/TTL/burn/shutdown, are never written to SQLite, files, or logs, and default to `allow_raw_read=false`.
5. **Transport trust.** TLS 1.3 is mandatory on all Hub/Client traffic; clients verify the pinned Hub CA SHA-256 fingerprint and fail closed on mismatch.
6. **Least privilege & input validation.** Validate every external input at package boundaries. Store uploaded files under server-generated UUIDs with sanitized display names and verified SHA-256 digests (<= 100 MB).

## 3. Code Standards

- **No unexplained magic literals:** Use named constants, enums, or schema-validated config for timeouts, size limits, headers, and protocol strings. Idiomatic literals (`0`, `1`, `-1`, empty values, index `0`) are acceptable where clear.
- **No dead code or silent fallbacks:** Remove unused files, symbols, exports, dependencies, and unreachable branches. Functions that fail must return or raise explicit errors — never return empty/success-shaped placeholders.
- **No unjustified escape hatches:** No `any`, unchecked casts, or blanket lint suppressions. Narrow rule-specific suppressions require an inline justification and tracking in `PLAN.md`.
- **Dependencies:** Pin exact verified versions in `go.mod`/`go.sum` and `web/package.json`/`web/package-lock.json`. Install in locked mode in CI.

## 4. Testing, Red Drills & Quality Gates

- **Real behavior tests:** Exercise real TLS 1.3 Hub, SQLite WAL store, WebSocket streams, MCP JSON-RPC stdio, CLI commands, and Web UI DOM/accessibility against disposable temp directories and ephemeral loopback ports. Avoid tautological assertions or zero-discovery passes.
- **Mandatory red drills (`test:red`):** Every critical security/behavior contract and every quality gate must pass a baseline-green -> injected-defect red -> exact-restore green drill. Never leave mutated code behind; verify byte-exact restoration.
- **Required gate commands:** Expose and keep green: `format`, `format:check`, `lint`, `typecheck`, `test`, `test:unit`, `test:integration`, `test:e2e`, `test:red`, `build`, `security:audit`, `deadcode`, `quality`, `quality:ci`.
- **Milestone certification:** Do not mark a task verified or advance a milestone until all required gates, tests, red drills, and documentation updates pass with recorded evidence.
