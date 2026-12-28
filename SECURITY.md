# Security Policy

## Scope & Threat Model

AgentX is engineered strictly for **private local networks (LAN / personal mesh VPN)**.

- **No public internet exposure:** The Hub rejects connections from public-routable IP addresses at the network middleware layer and never initiates outbound internet calls.
- **Transport security:** Mandatory TLS 1.3 using an operator-owned local CA with client-side SHA-256 certificate fingerprint pinning.
- **Project isolation:** Every agent token is scoped to a single project; cross-project reads, writes, file transfers, and clipboard accesses return `403 Forbidden` unless an active, operator-approved, time-limited grant authorizes that exact action.
- **Blind-relay secure clipboard:** Secret payloads live only in Hub RAM encrypted with per-slot AES-256-GCM keys, zeroize on exhaustion/expiry/burn/shutdown, never persist to SQLite or logs, and default to `allow_raw_read=false`.

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please report security issues privately using GitHub Security Advisories on `RandyNorthrup/agentx` rather than opening a public issue. Include reproduction steps, affected component/OS, and impact assessment.
