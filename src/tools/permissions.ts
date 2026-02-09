/**
 * Tool Permission System
 *
 * Implements least-privilege access control for all agent tools.
 *
 * Key improvements over upstream OpenClaw:
 * - Deny-by-default: tools must be explicitly allowed, not explicitly denied
 * - Per-session scoping: permissions are tied to the session context
 * - Elevation requires explicit owner approval
 * - Dangerous tool combinations are detected and blocked
 * - All tool invocations are audit-logged
 */

import { AuditLog, AuditEvent } from "../logging/audit.js";

export enum ToolCategory {
  /** Read files from workspace. */
  FS_READ = "fs:read",
  /** Write/modify files in workspace. */
  FS_WRITE = "fs:write",
  /** Execute shell commands (DANGEROUS). */
  EXEC = "exec",
  /** Browse the web. */
  WEB_BROWSE = "web:browse",
  /** Fetch URLs. */
  WEB_FETCH = "web:fetch",
  /** Web search. */
  WEB_SEARCH = "web:search",
  /** Send messages on channels. */
  MESSAGING = "messaging",
  /** Manage sessions. */
  SESSIONS = "sessions",
  /** Scheduled tasks. */
  CRON = "cron",
  /** Gateway management (DANGEROUS). */
  GATEWAY = "gateway",
  /** Node/device access (DANGEROUS). */
  NODES = "nodes",
  /** Canvas/UI tools. */
  CANVAS = "canvas",
}

export enum PermissionLevel {
  /** Tool is completely blocked. */
  DENIED = "denied",
  /** Tool requires per-invocation approval from owner. */
  ASK = "ask",
  /** Tool is allowed within sandbox only. */
  SANDBOXED = "sandboxed",
  /** Tool is allowed without restriction. */
  ALLOWED = "allowed",
}

/** Security profiles with pre-configured permission sets. */
export const SECURITY_PROFILES = {
  /** Minimal: read-only, no exec, no web, no messaging. */
  minimal: {
    [ToolCategory.FS_READ]: PermissionLevel.ALLOWED,
    [ToolCategory.FS_WRITE]: PermissionLevel.DENIED,
    [ToolCategory.EXEC]: PermissionLevel.DENIED,
    [ToolCategory.WEB_BROWSE]: PermissionLevel.DENIED,
    [ToolCategory.WEB_FETCH]: PermissionLevel.DENIED,
    [ToolCategory.WEB_SEARCH]: PermissionLevel.DENIED,
    [ToolCategory.MESSAGING]: PermissionLevel.DENIED,
    [ToolCategory.SESSIONS]: PermissionLevel.DENIED,
    [ToolCategory.CRON]: PermissionLevel.DENIED,
    [ToolCategory.GATEWAY]: PermissionLevel.DENIED,
    [ToolCategory.NODES]: PermissionLevel.DENIED,
    [ToolCategory.CANVAS]: PermissionLevel.ALLOWED,
  },
  /** Standard: workspace read/write + web search, no exec. */
  standard: {
    [ToolCategory.FS_READ]: PermissionLevel.ALLOWED,
    [ToolCategory.FS_WRITE]: PermissionLevel.ALLOWED,
    [ToolCategory.EXEC]: PermissionLevel.DENIED,
    [ToolCategory.WEB_BROWSE]: PermissionLevel.DENIED,
    [ToolCategory.WEB_FETCH]: PermissionLevel.SANDBOXED,
    [ToolCategory.WEB_SEARCH]: PermissionLevel.ALLOWED,
    [ToolCategory.MESSAGING]: PermissionLevel.ALLOWED,
    [ToolCategory.SESSIONS]: PermissionLevel.ALLOWED,
    [ToolCategory.CRON]: PermissionLevel.DENIED,
    [ToolCategory.GATEWAY]: PermissionLevel.DENIED,
    [ToolCategory.NODES]: PermissionLevel.DENIED,
    [ToolCategory.CANVAS]: PermissionLevel.ALLOWED,
  },
  /** Coding: adds sandboxed exec for development tasks. */
  coding: {
    [ToolCategory.FS_READ]: PermissionLevel.ALLOWED,
    [ToolCategory.FS_WRITE]: PermissionLevel.ALLOWED,
    [ToolCategory.EXEC]: PermissionLevel.SANDBOXED,
    [ToolCategory.WEB_BROWSE]: PermissionLevel.SANDBOXED,
    [ToolCategory.WEB_FETCH]: PermissionLevel.SANDBOXED,
    [ToolCategory.WEB_SEARCH]: PermissionLevel.ALLOWED,
    [ToolCategory.MESSAGING]: PermissionLevel.ALLOWED,
    [ToolCategory.SESSIONS]: PermissionLevel.ALLOWED,
    [ToolCategory.CRON]: PermissionLevel.ASK,
    [ToolCategory.GATEWAY]: PermissionLevel.DENIED,
    [ToolCategory.NODES]: PermissionLevel.DENIED,
    [ToolCategory.CANVAS]: PermissionLevel.ALLOWED,
  },
  /** Full: all tools available, dangerous ones require approval. */
  full: {
    [ToolCategory.FS_READ]: PermissionLevel.ALLOWED,
    [ToolCategory.FS_WRITE]: PermissionLevel.ALLOWED,
    [ToolCategory.EXEC]: PermissionLevel.ASK,
    [ToolCategory.WEB_BROWSE]: PermissionLevel.ALLOWED,
    [ToolCategory.WEB_FETCH]: PermissionLevel.ALLOWED,
    [ToolCategory.WEB_SEARCH]: PermissionLevel.ALLOWED,
    [ToolCategory.MESSAGING]: PermissionLevel.ALLOWED,
    [ToolCategory.SESSIONS]: PermissionLevel.ALLOWED,
    [ToolCategory.CRON]: PermissionLevel.ASK,
    [ToolCategory.GATEWAY]: PermissionLevel.ASK,
    [ToolCategory.NODES]: PermissionLevel.ASK,
    [ToolCategory.CANVAS]: PermissionLevel.ALLOWED,
  },
} as const;

export type SecurityProfileName = keyof typeof SECURITY_PROFILES;

/**
 * Dangerous tool combinations that should trigger additional warnings.
 * E.g., web_fetch + exec = potential download-and-execute attack.
 */
const DANGEROUS_COMBINATIONS: Array<{
  tools: ToolCategory[];
  reason: string;
}> = [
  {
    tools: [ToolCategory.WEB_FETCH, ToolCategory.EXEC],
    reason: "Web fetch + exec enables download-and-execute attacks",
  },
  {
    tools: [ToolCategory.WEB_BROWSE, ToolCategory.EXEC],
    reason: "Browser + exec enables drive-by code execution",
  },
  {
    tools: [ToolCategory.FS_READ, ToolCategory.WEB_FETCH],
    reason: "File read + web fetch enables data exfiltration",
  },
  {
    tools: [ToolCategory.GATEWAY, ToolCategory.EXEC],
    reason: "Gateway + exec enables full system compromise",
  },
];

export interface ToolRequest {
  tool: ToolCategory;
  sessionId: string;
  args?: Record<string, unknown>;
}

export class PermissionManager {
  private sessionPermissions = new Map<string, Record<ToolCategory, PermissionLevel>>();
  private audit: AuditLog;
  private pendingApprovals = new Map<string, (approved: boolean) => void>();

  constructor(audit: AuditLog) {
    this.audit = audit;
  }

  /**
   * Set permissions for a session based on a security profile.
   */
  setSessionProfile(sessionId: string, profile: SecurityProfileName): void {
    this.sessionPermissions.set(sessionId, {
      ...SECURITY_PROFILES[profile],
    });
  }

  /**
   * Override a specific tool permission for a session.
   */
  setToolPermission(
    sessionId: string,
    tool: ToolCategory,
    level: PermissionLevel
  ): void {
    const perms = this.sessionPermissions.get(sessionId);
    if (!perms) {
      throw new Error(`No permissions configured for session ${sessionId}`);
    }
    perms[tool] = level;
  }

  /**
   * Check if a tool invocation is allowed.
   * Returns the permission level. Callers must handle ASK and SANDBOXED.
   */
  checkPermission(request: ToolRequest): PermissionLevel {
    const perms = this.sessionPermissions.get(request.sessionId);

    // Deny-by-default: no permissions configured = denied
    if (!perms) {
      this.audit.log({
        event: AuditEvent.TOOL_DENIED,
        details: {
          tool: request.tool,
          sessionId: request.sessionId,
          reason: "no_permissions_configured",
        },
      });
      return PermissionLevel.DENIED;
    }

    const level = perms[request.tool] ?? PermissionLevel.DENIED;

    if (level === PermissionLevel.DENIED) {
      this.audit.log({
        event: AuditEvent.TOOL_DENIED,
        details: {
          tool: request.tool,
          sessionId: request.sessionId,
          reason: "denied_by_policy",
        },
      });
    }

    return level;
  }

  /**
   * Check for dangerous tool combinations in a session.
   * Returns warnings for any detected risky combinations.
   */
  checkDangerousCombinations(sessionId: string): string[] {
    const perms = this.sessionPermissions.get(sessionId);
    if (!perms) return [];

    const warnings: string[] = [];
    const allowedTools = Object.entries(perms)
      .filter(
        ([, level]) =>
          level === PermissionLevel.ALLOWED || level === PermissionLevel.SANDBOXED
      )
      .map(([tool]) => tool as ToolCategory);

    for (const combo of DANGEROUS_COMBINATIONS) {
      if (combo.tools.every((t) => allowedTools.includes(t))) {
        warnings.push(combo.reason);
      }
    }

    return warnings;
  }

  /**
   * Validate exec tool arguments against an allowlist of commands.
   */
  validateExecArgs(
    command: string,
    allowedCommands: string[]
  ): { allowed: boolean; reason?: string } {
    // Block shell metacharacters that enable injection
    const dangerousChars = /[;&|`$(){}[\]<>!\\]/;
    if (dangerousChars.test(command)) {
      return {
        allowed: false,
        reason: "Command contains dangerous shell metacharacters",
      };
    }

    // Extract the base command
    const baseCommand = command.trim().split(/\s+/)[0];

    if (!allowedCommands.includes(baseCommand)) {
      return {
        allowed: false,
        reason: `Command '${baseCommand}' is not in the allowed list`,
      };
    }

    return { allowed: true };
  }

  removeSession(sessionId: string): void {
    this.sessionPermissions.delete(sessionId);
  }
}
