/**
 * OpenClaw Secure — A security-hardened personal AI assistant
 *
 * This is a re-implementation of the OpenClaw gateway with defense-in-depth
 * security guardrails addressing every major vulnerability class identified
 * by security researchers (Trend Micro, Cisco, CrowdStrike, Bitdefender, etc.).
 *
 * Run with: node dist/index.js
 * Or in dev: npx tsx src/index.ts
 */

import { readFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { homedir } from "node:os";

import { SecureGateway, GatewayConfig } from "./gateway/server.js";
import { AuditLog, AuditEvent } from "./logging/audit.js";
import { PermissionManager, ToolCategory, PermissionLevel } from "./tools/permissions.js";
import { SandboxExecutor, IsolationLevel } from "./sandbox/executor.js";
import { SkillVerifier, SkillManifest } from "./skills/verifier.js";
import { ChannelAdapter, DmPolicy, GroupPolicy, SessionScope } from "./channels/adapter.js";
import { CredentialStore } from "./crypto/credential-store.js";
import { validateInput } from "./security/input-validator.js";
import {
  SecureConfig,
  SAFE_DEFAULTS,
  validateConfig,
  verifyFilePermissions,
} from "./config/schema.js";

const CONFIG_PATH = resolve(homedir(), ".openclaw-secure", "config.json");

export class OpenClawSecure {
  private gateway: SecureGateway | null = null;
  private audit: AuditLog;
  private permissions: PermissionManager;
  private sandbox: SandboxExecutor;
  private skills: SkillVerifier;
  private channels: ChannelAdapter;
  private credentials: CredentialStore;
  private config: SecureConfig;

  constructor(config: SecureConfig) {
    this.config = config;

    // Initialize audit logging first — everything else depends on it
    this.audit = new AuditLog({
      logDir: expandPath(config.logging.auditDir),
      redactSensitiveData: config.logging.redactSensitiveData,
      maxFileSizeBytes: config.logging.maxFileSizeBytes,
      maxRotatedFiles: config.logging.maxRotatedFiles,
      onCriticalEvent: (entry) => {
        console.error(`[SECURITY ALERT] ${entry.event}: ${JSON.stringify(entry.details)}`);
      },
    });

    // Initialize subsystems
    this.permissions = new PermissionManager(this.audit);
    this.sandbox = new SandboxExecutor(
      {
        defaultLevel: config.sandbox.enabled
          ? (config.sandbox.defaultLevel as IsolationLevel)
          : IsolationLevel.HOST,
        dockerImage: config.sandbox.dockerImage,
        timeoutMs: config.sandbox.timeoutMs,
        maxMemoryMb: config.sandbox.maxMemoryMb,
        maxPids: config.sandbox.maxPids,
        workspacePath: expandPath(config.agents.defaults.workspace),
      },
      this.audit
    );

    this.skills = new SkillVerifier(this.audit);
    this.channels = new ChannelAdapter(this.audit);
    this.credentials = new CredentialStore(
      expandPath(config.credentials.storePath)
    );

    // Register configured channels
    for (const [channelId, channelConfig] of Object.entries(config.channels)) {
      this.channels.registerChannel({
        channelId,
        dmPolicy: channelConfig.dmPolicy as DmPolicy,
        groupPolicy: channelConfig.groupPolicy as GroupPolicy,
        sessionScope: channelConfig.sessionScope as SessionScope,
        allowedSenders: channelConfig.allowedSenders,
        allowedGroups: channelConfig.allowedGroups,
        requireMentionInGroups: channelConfig.requireMentionInGroups,
        rateLimitPerMinute: channelConfig.rateLimitPerMinute,
      });
    }
  }

  /**
   * Start the secure gateway.
   */
  async start(): Promise<void> {
    console.log("OpenClaw Secure — Starting with hardened security defaults\n");

    // Print security posture summary
    this.printSecurityPosture();

    // Initialize the gateway
    this.gateway = new SecureGateway(
      {
        bind: this.config.gateway.bind,
        port: this.config.gateway.port,
        authToken: this.config.gateway.authToken,
        maxConnections: this.config.gateway.maxConnections,
        idleTimeoutMs: this.config.gateway.idleTimeoutMs,
        maxMessageSize: this.config.gateway.maxMessageSize,
        requireTlsForNonLoopback: this.config.gateway.requireTlsForNonLoopback,
      },
      this.audit
    );

    // Wire up message processing pipeline
    this.gateway.on("message", async ({ ws, data, remoteAddress }) => {
      try {
        const msg = JSON.parse(data);
        await this.handleGatewayMessage(msg, ws);
      } catch (err) {
        this.audit.log({
          event: AuditEvent.GATEWAY_ERROR,
          details: { error: String(err), remoteAddress },
        });
      }
    });

    // Wire up pairing notifications
    this.channels.on("pairing_required", (info) => {
      console.log(
        `[PAIRING] New contact on ${info.channelId}: ${info.senderId}` +
          ` — Code: ${info.code} (expires: ${new Date(info.expiresAt).toLocaleTimeString()})`
      );
    });

    await this.gateway.start();

    console.log(
      `\nGateway listening on ${this.config.gateway.bind === "loopback" ? "127.0.0.1" : "0.0.0.0"}:${this.config.gateway.port}`
    );
    console.log("All connections require authentication.");
  }

  /**
   * Graceful shutdown.
   */
  async stop(): Promise<void> {
    await this.sandbox.killAll();
    await this.gateway?.stop();
    this.credentials.lock();

    await this.audit.log({
      event: AuditEvent.GATEWAY_STOP,
      details: { reason: "shutdown" },
    });
  }

  private async handleGatewayMessage(
    msg: Record<string, unknown>,
    _ws: unknown
  ): Promise<void> {
    // Route through appropriate handler based on message type
    switch (msg.type) {
      case "channel_message":
        await this.handleChannelMessage(msg);
        break;
      case "tool_request":
        await this.handleToolRequest(msg);
        break;
      case "skill_install":
        await this.handleSkillInstall(msg);
        break;
      case "exec":
        await this.handleExecRequest(msg);
        break;
    }
  }

  private async handleChannelMessage(
    msg: Record<string, unknown>
  ): Promise<void> {
    const processed = await this.channels.processMessage({
      channelId: msg.channelId as string,
      senderId: msg.senderId as string,
      groupId: msg.groupId as string | undefined,
      content: msg.content as string,
      messageId: msg.messageId as string,
      timestamp: Date.now(),
    });

    if (!processed.allowed) {
      this.audit.log({
        event: AuditEvent.CHANNEL_BLOCKED,
        details: {
          channelId: msg.channelId,
          reason: processed.blockReason,
        },
      });
      return;
    }

    // Forward validated content to the agent runtime
    // The content is wrapped with untrusted markers by the input validator
    this.emit("agent_input", {
      sessionKey: processed.sessionKey,
      content: processed.validation.sanitized,
      riskScore: processed.validation.riskScore,
    });
  }

  private async handleToolRequest(
    msg: Record<string, unknown>
  ): Promise<void> {
    const sessionId = msg.sessionId as string;
    const tool = msg.tool as ToolCategory;

    const permission = this.permissions.checkPermission({
      tool,
      sessionId,
    });

    if (permission === PermissionLevel.DENIED) {
      return;
    }

    if (permission === PermissionLevel.ASK) {
      // Emit approval request — owner must approve
      this.emit("approval_required", { sessionId, tool, args: msg.args });
      return;
    }

    this.audit.log({
      event: AuditEvent.TOOL_INVOKED,
      details: { tool, sessionId, sandboxed: permission === PermissionLevel.SANDBOXED },
    });
  }

  private async handleExecRequest(
    msg: Record<string, unknown>
  ): Promise<void> {
    const command = msg.command as string;
    const sessionId = msg.sessionId as string;

    // Validate the command input
    const validation = validateInput(command, "skill");
    if (!validation.valid) {
      this.audit.log({
        event: AuditEvent.EXEC_BLOCKED,
        details: {
          command,
          sessionId,
          reason: "input_validation_failed",
          riskScore: validation.riskScore,
        },
      });
      return;
    }

    // Execute in sandbox
    const result = await this.sandbox.execute(command, undefined, sessionId);

    this.audit.log({
      event: AuditEvent.EXEC_COMPLETE,
      details: {
        command,
        sessionId,
        exitCode: result.exitCode,
        timedOut: result.timedOut,
        durationMs: result.durationMs,
      },
    });
  }

  private async handleSkillInstall(
    msg: Record<string, unknown>
  ): Promise<void> {
    const manifest = msg.manifest as SkillManifest;
    const source = msg.source as string;

    const result = await this.skills.verifySkill(manifest, source);

    if (!result.approved) {
      this.audit.log({
        event: AuditEvent.SKILL_REJECTED,
        details: {
          skillId: manifest.id,
          reason: result.reason,
          riskLevel: result.analysis.riskLevel,
        },
      });
    }
  }

  private emit(event: string, data: unknown): void {
    // Internal event routing — placeholder for full event system
    void event;
    void data;
  }

  private printSecurityPosture(): void {
    const lines = [
      "Security Posture:",
      `  Bind:           ${this.config.gateway.bind === "loopback" ? "127.0.0.1 (loopback only)" : "0.0.0.0 (LAN)"}`,
      `  Auth:           Required (${this.config.gateway.authToken.length}-char token)`,
      `  Sandbox:        ${this.config.sandbox.enabled ? `ON (${this.config.sandbox.defaultLevel})` : "OFF"}`,
      `  TLS Required:   ${this.config.gateway.requireTlsForNonLoopback ? "Yes" : "No"}`,
      `  Skill Signing:  ${this.config.skills.requireSignature ? "Required" : "Optional"}`,
      `  Audit Logging:  ${this.config.logging.redactSensitiveData ? "On (with redaction)" : "On (no redaction)"}`,
      `  Channels:       ${Object.keys(this.config.channels).length} configured`,
      `  Profile:        ${this.config.agents.defaults.securityProfile}`,
    ];
    console.log(lines.join("\n"));
  }
}

/**
 * Load and validate configuration, then start the gateway.
 */
async function main(): Promise<void> {
  let config: SecureConfig = { ...SAFE_DEFAULTS };

  // Load user config if it exists
  if (existsSync(CONFIG_PATH)) {
    // Verify file permissions first
    const permCheck = await verifyFilePermissions(CONFIG_PATH);
    if (!permCheck.secure) {
      console.error("[SECURITY] Config file permission issues:");
      for (const issue of permCheck.issues) {
        console.error(`  - ${issue}`);
      }
      process.exit(1);
    }

    const raw = await readFile(CONFIG_PATH, "utf-8");
    const userConfig = JSON.parse(raw);

    // Validate against schema
    const validation = validateConfig(userConfig);
    if (!validation.valid) {
      console.error("[CONFIG ERROR] Invalid configuration:");
      for (const err of validation.errors) {
        console.error(`  ${err.path}: ${err.message}`);
      }
      process.exit(1);
    }

    // Print warnings
    for (const warning of validation.warnings) {
      console.warn(warning);
    }

    // Merge with safe defaults (user values override defaults)
    config = deepMerge(SAFE_DEFAULTS, userConfig) as SecureConfig;
  } else {
    console.error(
      `[CONFIG] No config file found at ${CONFIG_PATH}\n` +
        "Generate a starter config with: openclaw-secure init\n" +
        "Or provide a config with auth token (minimum 32 characters)."
    );
    process.exit(1);
  }

  const app = new OpenClawSecure(config);

  // Graceful shutdown handlers
  process.on("SIGINT", async () => {
    console.log("\nShutting down...");
    await app.stop();
    process.exit(0);
  });

  process.on("SIGTERM", async () => {
    await app.stop();
    process.exit(0);
  });

  await app.start();
}

function expandPath(p: string): string {
  if (p.startsWith("~")) {
    return resolve(homedir(), p.slice(2));
  }
  return resolve(p);
}

function deepMerge(target: unknown, source: unknown): unknown {
  if (
    typeof target !== "object" ||
    typeof source !== "object" ||
    target === null ||
    source === null
  ) {
    return source;
  }

  const result: Record<string, unknown> = { ...(target as Record<string, unknown>) };
  for (const [key, value] of Object.entries(source as Record<string, unknown>)) {
    if (key in result && typeof result[key] === "object" && typeof value === "object") {
      result[key] = deepMerge(result[key], value);
    } else {
      result[key] = value;
    }
  }
  return result;
}

// Run if this is the main module
main().catch((err) => {
  console.error("Fatal error:", err);
  process.exit(1);
});
