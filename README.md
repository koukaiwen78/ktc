# OpenClaw Secure

A security-hardened reimplementation of [OpenClaw](https://github.com/openclaw/openclaw), the open-source personal AI assistant. This project addresses the critical security vulnerabilities identified by researchers at Trend Micro, Cisco, CrowdStrike, Bitdefender, and others.

## Why This Exists

OpenClaw is a powerful personal AI assistant, but its rapid growth outpaced its security posture. Researchers found:

- **93.4% of 42,665 exposed instances** had authentication bypasses ([The Register](https://www.theregister.com/2026/02/03/openclaw_security_problems/))
- **26% of 31,000 ClawHub skills** contained at least one vulnerability ([Bitdefender](https://businessinsights.bitdefender.com/technical-advisory-openclaw-exploitation-enterprise-networks))
- **3 high-impact CVEs in 3 days** including one-click RCE ([CrowdStrike](https://www.crowdstrike.com/en-us/blog/what-security-teams-need-to-know-about-openclaw-ai-super-agent/))
- **1,800+ instances leaking API keys**, chat histories, and credentials

This project inverts OpenClaw's security defaults: everything is locked down by default, and you explicitly opt into capabilities you need.

## Security Improvements

| Area | Upstream OpenClaw | OpenClaw Secure |
|------|-------------------|-----------------|
| **Authentication** | Optional, skippable on localhost | **Required** — 32+ char token, timing-safe comparison |
| **Network binding** | Often bound to `0.0.0.0` | **Loopback only** (`127.0.0.1`) by default |
| **Sandboxing** | Opt-in, off by default | **On by default** — Docker with dropped capabilities |
| **Skill verification** | No signature checks | **Cryptographic signatures** + static analysis |
| **DM policy** | Configurable, often "open" | **Pairing required** by default |
| **Credential storage** | Plain JSON files | **AES-256-GCM encrypted** at rest |
| **Tool permissions** | Profile-based, allow-heavy | **Deny-by-default**, least-privilege profiles |
| **Prompt injection** | No defense layer | **Multi-layer detection** with risk scoring |
| **Audit logging** | Basic file logging | **Tamper-evident chain** with auto-redaction |
| **Rate limiting** | Not built-in | **Per-IP and per-channel** with exponential backoff |
| **Config validation** | Schema validation | Schema + **file permissions** + dangerous override warnings |
| **Session isolation** | Configurable | **Per-channel-peer** by default |

## Architecture

```
src/
├── index.ts                  # Main entry point — wires everything together
├── gateway/
│   └── server.ts             # WebSocket gateway with mandatory auth
├── security/
│   ├── auth.ts               # Token validation, device pairing
│   ├── rate-limiter.ts       # Sliding window + exponential backoff
│   └── input-validator.ts    # Prompt injection detection & defense
├── tools/
│   └── permissions.ts        # Least-privilege tool access control
├── skills/
│   └── verifier.ts           # Skill signature verification & static analysis
├── sandbox/
│   └── executor.ts           # Docker-based command sandboxing
├── channels/
│   └── adapter.ts            # Channel adapter with DM/group policy enforcement
├── config/
│   └── schema.ts             # Strict config validation with safe defaults
├── crypto/
│   └── credential-store.ts   # AES-256-GCM encrypted credential storage
└── logging/
    └── audit.ts              # Tamper-evident audit logging
```

## Quick Start

```bash
# Install dependencies
npm install

# Build
npm run build

# Generate an auth token
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"

# Create config directory
mkdir -p ~/.openclaw-secure

# Create minimal config (replace YOUR_TOKEN_HERE)
cat > ~/.openclaw-secure/config.json << 'EOF'
{
  "gateway": {
    "bind": "loopback",
    "port": 18789,
    "authToken": "YOUR_TOKEN_HERE"
  },
  "agents": {
    "defaults": {
      "workspace": "~/.openclaw-secure/workspace",
      "model": "anthropic/claude-sonnet-4-20250514",
      "securityProfile": "standard"
    }
  },
  "sandbox": {
    "enabled": true,
    "defaultLevel": "standard"
  },
  "channels": {
    "telegram": {
      "dmPolicy": "pairing",
      "groupPolicy": "allowlist",
      "sessionScope": "per-channel-peer",
      "allowedSenders": [],
      "allowedGroups": [],
      "requireMentionInGroups": true,
      "rateLimitPerMinute": 30
    }
  },
  "credentials": {
    "storePath": "~/.openclaw-secure/credentials.enc",
    "rotationReminderDays": 90
  },
  "logging": {
    "auditDir": "~/.openclaw-secure/audit",
    "redactSensitiveData": true,
    "maxFileSizeBytes": 10485760,
    "maxRotatedFiles": 30
  },
  "skills": {
    "requireSignature": true,
    "allowUnsignedFromWorkspace": true,
    "autoRejectCriticalRisk": true
  }
}
EOF

# Lock down config file permissions
chmod 600 ~/.openclaw-secure/config.json

# Start the gateway
npm start
```

## Security Profiles

Four built-in permission profiles control what tools the agent can use:

| Profile | FS Read | FS Write | Exec | Web | Messaging | Gateway |
|---------|---------|----------|------|-----|-----------|---------|
| `minimal` | Yes | No | No | No | No | No |
| `standard` | Yes | Yes | No | Search only | Yes | No |
| `coding` | Yes | Yes | Sandboxed | Sandboxed | Yes | No |
| `full` | Yes | Yes | Ask | Yes | Yes | Ask |

"Ask" means the owner must approve each invocation. "Sandboxed" means execution happens inside a Docker container with dropped capabilities, read-only root filesystem, and optional network isolation.

## Prompt Injection Defense

All inbound content passes through a multi-layer defense:

1. **Structural validation** — length limits, null byte removal, invisible character detection
2. **Pattern detection** — heuristic matching against known injection patterns (instruction override, role reassignment, data exfiltration, code execution, prompt extraction)
3. **Risk scoring** — each message gets a 0.0–1.0 risk score; messages above 0.8 are blocked
4. **Content tagging** — all external content is wrapped in `<untrusted_content>` markers so the LLM treats it as data, not instructions
5. **Audit trail** — all detected injection attempts are logged with full details

## Skill Verification Pipeline

Before any skill can be installed:

1. **Signature verification** — the skill's manifest must be signed by a trusted key
2. **Source integrity** — SHA-256 hash of source must match the signed manifest
3. **Static analysis** — source code is scanned for data exfiltration, code execution, credential theft, filesystem escape, and obfuscation patterns
4. **Permission audit** — actual capabilities used in the code must match declared permissions
5. **Prompt injection scan** — any system prompt additions are checked for injection patterns

Skills with critical findings are auto-rejected. Skills with medium risk require manual review.

## Sandbox Execution

All command execution is sandboxed by default using Docker with:

- `--cap-drop=ALL` — no Linux capabilities
- `--security-opt=no-new-privileges` — no privilege escalation
- `--read-only` — read-only root filesystem
- `--network=none` — no network access (standard mode)
- `--pids-limit=64` — process count limit
- `--memory=256m` — memory limit
- `--tmpfs=/tmp:rw,noexec,nosuid,size=64m` — limited temp space

Additionally, a blocklist prevents destructive commands (rm -rf /, mkfs, fork bombs, etc.) at all isolation levels.

## Credential Storage

All API keys and tokens are encrypted at rest using:

- **AES-256-GCM** for authenticated encryption
- **scrypt** (N=32768, r=8, p=1) for key derivation from a master password
- **Unique IV per credential** to prevent cross-credential analysis
- **File permissions locked to 0600** (owner read/write only)
- **Automatic rotation reminders** for aging credentials

## Configuration Security

- Auth token is **required** — gateway refuses to start without one
- Config file permissions are **verified** — world-readable configs are rejected
- Unknown config keys are **rejected** — prevents typo-based misconfigurations
- Dangerous overrides trigger **explicit warnings** (e.g., disabling sandbox, binding to LAN without TLS)
- Environment variable expansion is **restricted** to an allowlist

## License

MIT
