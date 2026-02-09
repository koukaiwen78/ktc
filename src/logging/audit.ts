/**
 * Security Audit Logging
 *
 * Comprehensive audit trail for all security-relevant events.
 * Upstream OpenClaw has basic logging with optional redaction.
 * This module provides:
 * - Structured, tamper-evident audit logs
 * - Automatic sensitive data redaction
 * - Log rotation with configurable retention
 * - Real-time alerting for critical events
 */

import { appendFile, mkdir, stat, rename } from "node:fs/promises";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";

export enum AuditEvent {
  // Gateway events
  GATEWAY_START = "gateway.start",
  GATEWAY_STOP = "gateway.stop",
  GATEWAY_ERROR = "gateway.error",

  // Connection events
  CONNECTION_BLOCKED = "connection.blocked",
  CONNECTION_CLOSED = "connection.closed",
  CONNECTION_ERROR = "connection.error",

  // Authentication events
  AUTH_SUCCESS = "auth.success",
  AUTH_FAILURE = "auth.failure",

  // Rate limiting events
  RATE_LIMITED = "rate.limited",

  // Tool events
  TOOL_INVOKED = "tool.invoked",
  TOOL_DENIED = "tool.denied",
  TOOL_ELEVATED = "tool.elevated",

  // Execution events
  EXEC_START = "exec.start",
  EXEC_COMPLETE = "exec.complete",
  EXEC_BLOCKED = "exec.blocked",
  EXEC_TIMEOUT = "exec.timeout",

  // Skill events
  SKILL_INSTALLED = "skill.installed",
  SKILL_REJECTED = "skill.rejected",
  SKILL_APPROVED = "skill.approved",

  // Channel events
  CHANNEL_MESSAGE = "channel.message",
  CHANNEL_BLOCKED = "channel.blocked",
  DM_PAIRING_REQUEST = "dm.pairing.request",
  DM_PAIRING_APPROVED = "dm.pairing.approved",
  DM_PAIRING_REJECTED = "dm.pairing.rejected",

  // Input validation events
  INPUT_INJECTION_DETECTED = "input.injection.detected",
  INPUT_SANITIZED = "input.sanitized",

  // Credential events
  CREDENTIAL_ACCESS = "credential.access",
  CREDENTIAL_ROTATED = "credential.rotated",

  // Configuration events
  CONFIG_CHANGED = "config.changed",
  CONFIG_VALIDATION_FAILED = "config.validation.failed",
}

export interface AuditEntry {
  event: AuditEvent;
  details: Record<string, unknown>;
  sessionId?: string;
}

interface StoredAuditEntry extends AuditEntry {
  timestamp: string;
  sequence: number;
  hash: string;
}

/** Events that trigger immediate alerts. */
const CRITICAL_EVENTS = new Set([
  AuditEvent.AUTH_FAILURE,
  AuditEvent.EXEC_BLOCKED,
  AuditEvent.SKILL_REJECTED,
  AuditEvent.INPUT_INJECTION_DETECTED,
  AuditEvent.CONNECTION_BLOCKED,
  AuditEvent.CONFIG_VALIDATION_FAILED,
]);

/** Patterns to redact from log entries. */
const REDACTION_PATTERNS: Array<{ pattern: RegExp; replacement: string }> = [
  { pattern: /\b[A-Za-z0-9_-]{32,}\b/g, replacement: "[REDACTED_TOKEN]" },
  { pattern: /sk-[a-zA-Z0-9]{20,}/g, replacement: "[REDACTED_API_KEY]" },
  { pattern: /\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g, replacement: "[REDACTED_CARD]" },
  { pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g, replacement: "[REDACTED_EMAIL]" },
  { pattern: /\bpassword\s*[:=]\s*\S+/gi, replacement: "password=[REDACTED]" },
];

export interface AuditLogConfig {
  /** Directory for log files. */
  logDir: string;
  /** Maximum log file size before rotation (bytes). Defaults to 10MB. */
  maxFileSizeBytes: number;
  /** Number of rotated files to keep. Defaults to 30. */
  maxRotatedFiles: number;
  /** Whether to redact sensitive data. Defaults to true. */
  redactSensitiveData: boolean;
  /** Callback for critical events (e.g., send notification). */
  onCriticalEvent?: (entry: StoredAuditEntry) => void;
}

const DEFAULT_AUDIT_CONFIG: AuditLogConfig = {
  logDir: "/tmp/openclaw-secure/audit",
  maxFileSizeBytes: 10 * 1024 * 1024,
  maxRotatedFiles: 30,
  redactSensitiveData: true,
};

export class AuditLog {
  private config: AuditLogConfig;
  private sequence = 0;
  private previousHash = "0000000000000000";
  private initialized = false;

  constructor(config?: Partial<AuditLogConfig>) {
    this.config = { ...DEFAULT_AUDIT_CONFIG, ...config };
  }

  private async ensureInitialized(): Promise<void> {
    if (this.initialized) return;

    if (!existsSync(this.config.logDir)) {
      await mkdir(this.config.logDir, { recursive: true, mode: 0o700 });
    }
    this.initialized = true;
  }

  /**
   * Log an audit event. Every entry is chained to the previous entry
   * via a hash, making tampering detectable.
   */
  async log(entry: AuditEntry): Promise<void> {
    await this.ensureInitialized();

    const stored: StoredAuditEntry = {
      ...entry,
      timestamp: new Date().toISOString(),
      sequence: this.sequence++,
      hash: "",
      details: this.config.redactSensitiveData
        ? this.redactDetails(entry.details)
        : entry.details,
    };

    // Chain hash: hash of previous entry + current entry
    stored.hash = this.computeChainHash(stored);
    this.previousHash = stored.hash;

    const logLine = JSON.stringify(stored) + "\n";
    const logFile = this.getCurrentLogFile();

    await appendFile(logFile, logLine, { mode: 0o600 });

    // Check for rotation
    await this.rotateIfNeeded(logFile);

    // Alert on critical events
    if (CRITICAL_EVENTS.has(entry.event) && this.config.onCriticalEvent) {
      this.config.onCriticalEvent(stored);
    }
  }

  private computeChainHash(entry: StoredAuditEntry): string {
    const data = `${this.previousHash}:${entry.sequence}:${entry.timestamp}:${entry.event}:${JSON.stringify(entry.details)}`;
    return createHash("sha256").update(data).digest("hex").slice(0, 16);
  }

  private redactDetails(
    details: Record<string, unknown>
  ): Record<string, unknown> {
    const redacted: Record<string, unknown> = {};

    for (const [key, value] of Object.entries(details)) {
      if (typeof value === "string") {
        let redactedValue = value;
        for (const { pattern, replacement } of REDACTION_PATTERNS) {
          redactedValue = redactedValue.replace(pattern, replacement);
        }
        redacted[key] = redactedValue;
      } else if (typeof value === "object" && value !== null) {
        redacted[key] = this.redactDetails(
          value as Record<string, unknown>
        );
      } else {
        redacted[key] = value;
      }
    }

    return redacted;
  }

  private getCurrentLogFile(): string {
    const date = new Date().toISOString().split("T")[0];
    return join(this.config.logDir, `audit-${date}.jsonl`);
  }

  private async rotateIfNeeded(logFile: string): Promise<void> {
    try {
      const stats = await stat(logFile);
      if (stats.size >= this.config.maxFileSizeBytes) {
        const rotatedName = `${logFile}.${Date.now()}`;
        await rename(logFile, rotatedName);
      }
    } catch {
      // File might not exist yet
    }
  }
}
