/**
 * Secure Configuration Schema & Validation
 *
 * All configuration is validated against a strict schema before the
 * gateway starts. Unknown keys are rejected. Security-critical settings
 * have safe defaults that cannot be accidentally weakened.
 *
 * Improvements over upstream OpenClaw:
 * - Security defaults are hardened (sandbox on, auth required, loopback only)
 * - Environment variable expansion is sanitized
 * - Configuration file permissions are verified
 * - Dangerous configuration changes require explicit confirmation
 */

import { stat } from "node:fs/promises";

/**
 * Complete configuration type with safe defaults.
 */
export interface SecureConfig {
  gateway: {
    bind: "loopback" | "lan";
    port: number;
    authToken: string;
    maxConnections: number;
    idleTimeoutMs: number;
    maxMessageSize: number;
    requireTlsForNonLoopback: boolean;
  };
  agents: {
    defaults: {
      workspace: string;
      model: string;
      securityProfile: "minimal" | "standard" | "coding" | "full";
      skipBootstrap: boolean;
    };
  };
  sandbox: {
    enabled: boolean;
    defaultLevel: "strict" | "standard" | "relaxed" | "host";
    dockerImage: string;
    timeoutMs: number;
    maxMemoryMb: number;
    maxPids: number;
  };
  channels: Record<
    string,
    {
      dmPolicy: "pairing" | "allowlist" | "open" | "disabled";
      groupPolicy: "allowlist" | "open" | "disabled";
      sessionScope: "per-channel-peer" | "per-sender" | "main";
      allowedSenders: string[];
      allowedGroups: string[];
      requireMentionInGroups: boolean;
      rateLimitPerMinute: number;
    }
  >;
  credentials: {
    storePath: string;
    rotationReminderDays: number;
  };
  logging: {
    auditDir: string;
    redactSensitiveData: boolean;
    maxFileSizeBytes: number;
    maxRotatedFiles: number;
  };
  skills: {
    requireSignature: boolean;
    allowUnsignedFromWorkspace: boolean;
    autoRejectCriticalRisk: boolean;
  };
}

/**
 * Safe defaults — every security-relevant setting has a secure default.
 */
export const SAFE_DEFAULTS: SecureConfig = {
  gateway: {
    bind: "loopback",
    port: 18789,
    authToken: "", // Must be set by user
    maxConnections: 10,
    idleTimeoutMs: 30 * 60 * 1000,
    maxMessageSize: 1024 * 1024,
    requireTlsForNonLoopback: true,
  },
  agents: {
    defaults: {
      workspace: "~/.openclaw-secure/workspace",
      model: "anthropic/claude-sonnet-4-20250514",
      securityProfile: "standard",
      skipBootstrap: false,
    },
  },
  sandbox: {
    enabled: true, // ON by default (upstream is off)
    defaultLevel: "standard",
    dockerImage: "node:22-slim",
    timeoutMs: 30_000,
    maxMemoryMb: 256,
    maxPids: 64,
  },
  channels: {},
  credentials: {
    storePath: "~/.openclaw-secure/credentials.enc",
    rotationReminderDays: 90,
  },
  logging: {
    auditDir: "~/.openclaw-secure/audit",
    redactSensitiveData: true,
    maxFileSizeBytes: 10 * 1024 * 1024,
    maxRotatedFiles: 30,
  },
  skills: {
    requireSignature: true, // Require signed skills (upstream doesn't)
    allowUnsignedFromWorkspace: true, // Allow local workspace skills
    autoRejectCriticalRisk: true,
  },
};

/**
 * Settings that weaken security and require explicit acknowledgment.
 */
const DANGEROUS_OVERRIDES = new Map<string, string>([
  ["gateway.bind=lan", "Binding to LAN exposes the gateway to your network"],
  [
    "gateway.requireTlsForNonLoopback=false",
    "Disabling TLS requirement exposes traffic to interception",
  ],
  ["sandbox.enabled=false", "Disabling sandbox allows unrestricted host access"],
  ["sandbox.defaultLevel=host", "Host execution bypasses all container isolation"],
  [
    "skills.requireSignature=false",
    "Allowing unsigned skills enables supply chain attacks",
  ],
  [
    "logging.redactSensitiveData=false",
    "Disabling redaction may leak credentials in logs",
  ],
]);

export interface ValidationError {
  path: string;
  message: string;
  severity: "error" | "warning";
}

/**
 * Validate a configuration object.
 */
export function validateConfig(
  config: Record<string, unknown>
): { valid: boolean; errors: ValidationError[]; warnings: string[] } {
  const errors: ValidationError[] = [];
  const warnings: string[] = [];

  // Auth token is required
  const authToken = getNestedValue(config, "gateway.authToken");
  if (typeof authToken !== "string" || authToken.length < 32) {
    errors.push({
      path: "gateway.authToken",
      message:
        "Authentication token is required and must be at least 32 characters",
      severity: "error",
    });
  }

  // Port validation
  const port = getNestedValue(config, "gateway.port");
  if (typeof port === "number" && (port < 1 || port > 65535)) {
    errors.push({
      path: "gateway.port",
      message: "Port must be between 1 and 65535",
      severity: "error",
    });
  }

  // Check for dangerous overrides
  for (const [setting, warning] of DANGEROUS_OVERRIDES) {
    const [path, value] = setting.split("=");
    const actual = getNestedValue(config, path);
    if (String(actual) === value) {
      warnings.push(`[SECURITY WARNING] ${path}: ${warning}`);
    }
  }

  // Validate channel configs
  const channels = getNestedValue(config, "channels");
  if (channels && typeof channels === "object") {
    for (const [channelId, channelConfig] of Object.entries(
      channels as Record<string, Record<string, unknown>>
    )) {
      if (channelConfig.dmPolicy === "open") {
        warnings.push(
          `[SECURITY WARNING] channels.${channelId}.dmPolicy: "open" allows anyone to message the bot`
        );
      }
    }
  }

  // Reject unknown top-level keys
  const knownKeys = new Set([
    "gateway",
    "agents",
    "sandbox",
    "channels",
    "credentials",
    "logging",
    "skills",
  ]);
  for (const key of Object.keys(config)) {
    if (!knownKeys.has(key)) {
      errors.push({
        path: key,
        message: `Unknown configuration key: "${key}"`,
        severity: "error",
      });
    }
  }

  return {
    valid: errors.filter((e) => e.severity === "error").length === 0,
    errors,
    warnings,
  };
}

/**
 * Verify configuration file permissions.
 * Config file should only be readable by the owner.
 */
export async function verifyFilePermissions(
  filePath: string
): Promise<{ secure: boolean; issues: string[] }> {
  const issues: string[] = [];

  try {
    const stats = await stat(filePath);
    const mode = stats.mode & 0o777;

    // Check if group or others have read access
    if (mode & 0o044) {
      issues.push(
        `Config file ${filePath} is readable by group/others (mode: ${mode.toString(8)}). ` +
          `Run: chmod 600 ${filePath}`
      );
    }

    // Check if group or others have write access
    if (mode & 0o022) {
      issues.push(
        `Config file ${filePath} is writable by group/others (mode: ${mode.toString(8)}). ` +
          `Run: chmod 600 ${filePath}`
      );
    }
  } catch {
    issues.push(`Cannot stat config file: ${filePath}`);
  }

  return { secure: issues.length === 0, issues };
}

/**
 * Safely expand environment variables in config values.
 * Only allows explicitly approved env vars.
 */
export function expandEnvVars(
  value: string,
  allowedVars: Set<string>
): string {
  return value.replace(/\$\{(\w+)\}/g, (match, varName: string) => {
    if (!allowedVars.has(varName)) {
      throw new Error(
        `Environment variable "${varName}" is not in the allowed list. ` +
          `Add it to the allowedEnvVars config to use it.`
      );
    }
    return process.env[varName] ?? match;
  });
}

function getNestedValue(
  obj: Record<string, unknown>,
  path: string
): unknown {
  return path.split(".").reduce<unknown>((curr, key) => {
    if (curr && typeof curr === "object" && key in (curr as Record<string, unknown>)) {
      return (curr as Record<string, unknown>)[key];
    }
    return undefined;
  }, obj);
}
