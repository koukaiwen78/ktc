/**
 * Secure Channel Adapter Layer
 *
 * Manages inbound messages from all messaging platforms with
 * security-first DM policy enforcement.
 *
 * Key improvements over upstream OpenClaw:
 * - DM policy defaults to "pairing" (not "open")
 * - Group policy defaults to "allowlist" (not "open")
 * - All inbound messages pass through input validation
 * - Per-channel rate limiting
 * - Session isolation by default (per-channel-peer)
 * - Mention-gating enabled by default for groups
 */

import { EventEmitter } from "node:events";
import { validateInput, ValidationResult } from "../security/input-validator.js";
import { PairingManager } from "../security/auth.js";
import { RateLimiter } from "../security/rate-limiter.js";
import { AuditLog, AuditEvent } from "../logging/audit.js";

export enum DmPolicy {
  /** Require pairing code verification (DEFAULT). */
  PAIRING = "pairing",
  /** Only allow pre-approved contacts. */
  ALLOWLIST = "allowlist",
  /** Allow everyone (NOT recommended). */
  OPEN = "open",
  /** Block all DMs. */
  DISABLED = "disabled",
}

export enum GroupPolicy {
  /** Only respond in pre-approved groups (DEFAULT). */
  ALLOWLIST = "allowlist",
  /** Respond in all groups (requires mention-gating). */
  OPEN = "open",
  /** Block all group messages. */
  DISABLED = "disabled",
}

export enum SessionScope {
  /** Isolated sessions per channel + sender (DEFAULT). */
  PER_CHANNEL_PEER = "per-channel-peer",
  /** One session per sender across channels. */
  PER_SENDER = "per-sender",
  /** Shared main session for all DMs. */
  MAIN = "main",
}

export interface ChannelConfig {
  /** Channel identifier (e.g., "whatsapp", "telegram", "discord"). */
  channelId: string;
  /** DM policy. Defaults to PAIRING. */
  dmPolicy: DmPolicy;
  /** Group policy. Defaults to ALLOWLIST. */
  groupPolicy: GroupPolicy;
  /** Session scope. Defaults to PER_CHANNEL_PEER. */
  sessionScope: SessionScope;
  /** Allowed sender identifiers (phone numbers, usernames, etc.). */
  allowedSenders: string[];
  /** Allowed group identifiers. */
  allowedGroups: string[];
  /** Bot mention patterns for group mention-gating. */
  mentionPatterns: string[];
  /** Whether mention-gating is required in groups. Defaults to true. */
  requireMentionInGroups: boolean;
  /** Per-channel rate limit (messages per minute). Defaults to 30. */
  rateLimitPerMinute: number;
}

const DEFAULT_CHANNEL_CONFIG: Omit<ChannelConfig, "channelId"> = {
  dmPolicy: DmPolicy.PAIRING,
  groupPolicy: GroupPolicy.ALLOWLIST,
  sessionScope: SessionScope.PER_CHANNEL_PEER,
  allowedSenders: [],
  allowedGroups: [],
  mentionPatterns: ["@openclaw"],
  requireMentionInGroups: true,
  rateLimitPerMinute: 30,
};

export interface InboundMessage {
  channelId: string;
  senderId: string;
  groupId?: string;
  content: string;
  messageId: string;
  timestamp: number;
}

export interface ProcessedMessage {
  original: InboundMessage;
  validation: ValidationResult;
  sessionKey: string;
  allowed: boolean;
  blockReason?: string;
}

export class ChannelAdapter extends EventEmitter {
  private channels = new Map<string, ChannelConfig>();
  private pairingManager: PairingManager;
  private rateLimiters = new Map<string, RateLimiter>();
  private approvedPeers = new Map<string, Set<string>>();
  private audit: AuditLog;

  constructor(audit: AuditLog) {
    super();
    this.audit = audit;
    this.pairingManager = new PairingManager(3, 600_000);
  }

  /**
   * Register a channel with its security configuration.
   */
  registerChannel(config: Partial<ChannelConfig> & { channelId: string }): void {
    const fullConfig: ChannelConfig = {
      ...DEFAULT_CHANNEL_CONFIG,
      ...config,
    };
    this.channels.set(config.channelId, fullConfig);

    // Initialize per-channel rate limiter
    this.rateLimiters.set(
      config.channelId,
      new RateLimiter({
        windowMs: 60_000,
        maxRequests: fullConfig.rateLimitPerMinute,
        blockDurationMs: 120_000,
      })
    );

    // Initialize approved peers from allowlist
    this.approvedPeers.set(
      config.channelId,
      new Set(fullConfig.allowedSenders)
    );
  }

  /**
   * Process an inbound message through all security layers.
   */
  async processMessage(msg: InboundMessage): Promise<ProcessedMessage> {
    const config = this.channels.get(msg.channelId);
    if (!config) {
      return this.blockedResult(msg, "Unknown channel");
    }

    // 1. Rate limiting
    const rateLimiter = this.rateLimiters.get(msg.channelId)!;
    const rateLimitKey = `${msg.channelId}:${msg.senderId}`;
    if (!rateLimiter.allowRequest(rateLimitKey)) {
      this.audit.log({
        event: AuditEvent.RATE_LIMITED,
        details: { channelId: msg.channelId, senderId: msg.senderId },
      });
      return this.blockedResult(msg, "Rate limited");
    }

    // 2. DM or group message handling
    if (msg.groupId) {
      return this.processGroupMessage(msg, config);
    } else {
      return this.processDmMessage(msg, config);
    }
  }

  private async processDmMessage(
    msg: InboundMessage,
    config: ChannelConfig
  ): Promise<ProcessedMessage> {
    switch (config.dmPolicy) {
      case DmPolicy.DISABLED:
        return this.blockedResult(msg, "DMs are disabled");

      case DmPolicy.ALLOWLIST: {
        const approved = this.approvedPeers.get(config.channelId);
        if (!approved?.has(msg.senderId)) {
          this.audit.log({
            event: AuditEvent.CHANNEL_BLOCKED,
            details: {
              channelId: config.channelId,
              senderId: msg.senderId,
              reason: "not_on_allowlist",
            },
          });
          return this.blockedResult(msg, "Sender not on allowlist");
        }
        break;
      }

      case DmPolicy.PAIRING: {
        const approved = this.approvedPeers.get(config.channelId);
        if (!approved?.has(msg.senderId)) {
          return this.handlePairingFlow(msg, config);
        }
        break;
      }

      case DmPolicy.OPEN:
        // Allowed but logged
        this.audit.log({
          event: AuditEvent.CHANNEL_MESSAGE,
          details: {
            channelId: config.channelId,
            senderId: msg.senderId,
            policy: "open",
          },
        });
        break;
    }

    return this.validateAndAllow(msg, config);
  }

  private async processGroupMessage(
    msg: InboundMessage,
    config: ChannelConfig
  ): Promise<ProcessedMessage> {
    switch (config.groupPolicy) {
      case GroupPolicy.DISABLED:
        return this.blockedResult(msg, "Group messages are disabled");

      case GroupPolicy.ALLOWLIST:
        if (!config.allowedGroups.includes(msg.groupId!)) {
          return this.blockedResult(msg, "Group not on allowlist");
        }
        break;

      case GroupPolicy.OPEN:
        break;
    }

    // Mention-gating for groups
    if (config.requireMentionInGroups) {
      const hasMention = config.mentionPatterns.some((pattern) =>
        msg.content.toLowerCase().includes(pattern.toLowerCase())
      );
      if (!hasMention) {
        return this.blockedResult(msg, "No bot mention in group message");
      }
    }

    return this.validateAndAllow(msg, config);
  }

  private handlePairingFlow(
    msg: InboundMessage,
    config: ChannelConfig
  ): ProcessedMessage {
    // Check if message contains a pairing code
    const codeMatch = msg.content.match(/^\d{6}$/);
    if (codeMatch) {
      const verified = this.pairingManager.verifyCode(
        config.channelId,
        msg.senderId,
        codeMatch[0]
      );

      if (verified) {
        // Add to approved peers
        const approved = this.approvedPeers.get(config.channelId) ?? new Set();
        approved.add(msg.senderId);
        this.approvedPeers.set(config.channelId, approved);

        this.audit.log({
          event: AuditEvent.DM_PAIRING_APPROVED,
          details: { channelId: config.channelId, senderId: msg.senderId },
        });

        // Allow this message through
        return this.validateAndAllow(msg, config);
      } else {
        this.audit.log({
          event: AuditEvent.DM_PAIRING_REJECTED,
          details: { channelId: config.channelId, senderId: msg.senderId },
        });
        return this.blockedResult(msg, "Invalid pairing code");
      }
    }

    // Generate pairing code for new sender
    const pairing = this.pairingManager.generateCode(
      config.channelId,
      msg.senderId
    );

    if (pairing) {
      this.audit.log({
        event: AuditEvent.DM_PAIRING_REQUEST,
        details: {
          channelId: config.channelId,
          senderId: msg.senderId,
          expiresAt: new Date(pairing.expiresAt).toISOString(),
        },
      });

      this.emit("pairing_required", {
        channelId: config.channelId,
        senderId: msg.senderId,
        code: pairing.code,
        expiresAt: pairing.expiresAt,
      });
    }

    return this.blockedResult(msg, "Pairing required");
  }

  private validateAndAllow(
    msg: InboundMessage,
    config: ChannelConfig
  ): ProcessedMessage {
    // Run input validation
    const source = msg.groupId ? "group" : "dm";
    const validation = validateInput(msg.content, source);

    // Log injection attempts
    if (validation.injectionPatterns.length > 0) {
      this.audit.log({
        event: AuditEvent.INPUT_INJECTION_DETECTED,
        details: {
          channelId: config.channelId,
          senderId: msg.senderId,
          riskScore: validation.riskScore,
          patterns: validation.injectionPatterns,
        },
      });
    }

    // Determine session key
    const sessionKey = this.computeSessionKey(msg, config);

    return {
      original: msg,
      validation,
      sessionKey,
      allowed: validation.valid,
      blockReason: validation.valid
        ? undefined
        : `Input flagged: risk score ${validation.riskScore}`,
    };
  }

  private computeSessionKey(
    msg: InboundMessage,
    config: ChannelConfig
  ): string {
    switch (config.sessionScope) {
      case SessionScope.PER_CHANNEL_PEER:
        return `${msg.channelId}:${msg.senderId}`;
      case SessionScope.PER_SENDER:
        return `sender:${msg.senderId}`;
      case SessionScope.MAIN:
        return "main";
    }
  }

  private blockedResult(
    msg: InboundMessage,
    reason: string
  ): ProcessedMessage {
    return {
      original: msg,
      validation: {
        valid: false,
        sanitized: "",
        warnings: [reason],
        riskScore: 0,
        injectionPatterns: [],
      },
      sessionKey: "",
      allowed: false,
      blockReason: reason,
    };
  }
}
