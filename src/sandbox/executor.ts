/**
 * Sandbox-First Execution Environment
 *
 * Key improvement: sandboxing is ON by default, not opt-in.
 *
 * Upstream OpenClaw runs commands on the host with full access by default.
 * This module inverts that: ALL command execution is sandboxed unless the
 * user explicitly opts out for the main session only.
 *
 * Isolation levels:
 * - STRICT: Docker container, no network, no host filesystem
 * - STANDARD: Docker container, limited network, workspace mount (read-only)
 * - RELAXED: Docker container, network allowed, workspace mount (read-write)
 * - HOST: Direct host execution (requires explicit opt-in + owner approval)
 */

import { spawn, SpawnOptions, ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { AuditLog, AuditEvent } from "../logging/audit.js";

export enum IsolationLevel {
  STRICT = "strict",
  STANDARD = "standard",
  RELAXED = "relaxed",
  HOST = "host",
}

export interface SandboxConfig {
  /** Default isolation level. Defaults to STANDARD. */
  defaultLevel: IsolationLevel;
  /** Docker image to use for sandboxed execution. */
  dockerImage: string;
  /** Maximum execution time in ms. Defaults to 30 seconds. */
  timeoutMs: number;
  /** Maximum memory in MB. Defaults to 256. */
  maxMemoryMb: number;
  /** Maximum CPU shares (relative weight). Defaults to 512. */
  cpuShares: number;
  /** Maximum number of processes inside the container. */
  maxPids: number;
  /** Workspace path on the host. */
  workspacePath: string;
  /** Commands that are blocked even in HOST mode. */
  blockedCommands: string[];
}

const DEFAULT_SANDBOX_CONFIG: SandboxConfig = {
  defaultLevel: IsolationLevel.STANDARD,
  dockerImage: "node:22-slim",
  timeoutMs: 30_000,
  maxMemoryMb: 256,
  cpuShares: 512,
  maxPids: 64,
  workspacePath: "",
  blockedCommands: [
    // System-destructive commands
    "rm -rf /",
    "mkfs",
    "dd if=/dev/zero",
    ":(){ :|:& };:",
    // Credential access
    "cat /etc/shadow",
    "cat /etc/passwd",
    // Package management (prevent persistent changes)
    "apt install",
    "apt-get install",
    "yum install",
    "npm install -g",
    // Network reconnaissance
    "nmap",
    "masscan",
    // Privilege escalation
    "chmod u+s",
    "chown root",
  ],
};

export interface ExecutionResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  containerId?: string;
  durationMs: number;
}

export class SandboxExecutor {
  private config: SandboxConfig;
  private audit: AuditLog;
  private activeContainers = new Set<string>();

  constructor(config: Partial<SandboxConfig>, audit: AuditLog) {
    this.config = { ...DEFAULT_SANDBOX_CONFIG, ...config };
    this.audit = audit;
  }

  /**
   * Execute a command in the appropriate sandbox level.
   */
  async execute(
    command: string,
    level?: IsolationLevel,
    sessionId?: string
  ): Promise<ExecutionResult> {
    const effectiveLevel = level ?? this.config.defaultLevel;

    // Block dangerous commands at ALL levels
    const blockReason = this.checkBlockedCommand(command);
    if (blockReason) {
      this.audit.log({
        event: AuditEvent.EXEC_BLOCKED,
        details: { command, reason: blockReason, sessionId },
      });
      return {
        exitCode: 1,
        stdout: "",
        stderr: `Blocked: ${blockReason}`,
        timedOut: false,
        durationMs: 0,
      };
    }

    this.audit.log({
      event: AuditEvent.EXEC_START,
      details: { command, level: effectiveLevel, sessionId },
    });

    const startTime = Date.now();

    switch (effectiveLevel) {
      case IsolationLevel.STRICT:
        return this.executeInDocker(command, {
          network: false,
          workspaceAccess: "none",
          startTime,
        });
      case IsolationLevel.STANDARD:
        return this.executeInDocker(command, {
          network: false,
          workspaceAccess: "ro",
          startTime,
        });
      case IsolationLevel.RELAXED:
        return this.executeInDocker(command, {
          network: true,
          workspaceAccess: "rw",
          startTime,
        });
      case IsolationLevel.HOST:
        return this.executeOnHost(command, startTime);
    }
  }

  private async executeInDocker(
    command: string,
    opts: {
      network: boolean;
      workspaceAccess: "none" | "ro" | "rw";
      startTime: number;
    }
  ): Promise<ExecutionResult> {
    const containerId = `openclaw-sandbox-${randomBytes(8).toString("hex")}`;
    this.activeContainers.add(containerId);

    const dockerArgs = [
      "run",
      "--rm",
      "--name",
      containerId,
      // Resource limits
      `--memory=${this.config.maxMemoryMb}m`,
      `--cpu-shares=${this.config.cpuShares}`,
      `--pids-limit=${this.config.maxPids}`,
      // Security: drop all capabilities, no privilege escalation
      "--cap-drop=ALL",
      "--security-opt=no-new-privileges",
      // Read-only root filesystem
      "--read-only",
      // Temporary writable directories
      "--tmpfs=/tmp:rw,noexec,nosuid,size=64m",
    ];

    // Network isolation
    if (!opts.network) {
      dockerArgs.push("--network=none");
    }

    // Workspace mounting
    if (opts.workspaceAccess !== "none" && this.config.workspacePath) {
      const mountOpt = opts.workspaceAccess === "ro" ? "ro" : "rw";
      dockerArgs.push(
        `-v=${this.config.workspacePath}:/workspace:${mountOpt}`
      );
      dockerArgs.push("-w=/workspace");
    }

    dockerArgs.push(this.config.dockerImage, "sh", "-c", command);

    try {
      const result = await this.spawnWithTimeout("docker", dockerArgs);
      return { ...result, containerId, durationMs: Date.now() - opts.startTime };
    } finally {
      this.activeContainers.delete(containerId);
    }
  }

  private async executeOnHost(
    command: string,
    startTime: number
  ): Promise<ExecutionResult> {
    // Host execution uses restricted shell with PATH limitations
    const result = await this.spawnWithTimeout("sh", ["-c", command], {
      env: {
        PATH: "/usr/local/bin:/usr/bin:/bin",
        HOME: this.config.workspacePath || "/tmp",
        // Prevent the command from seeing our secrets
        OPENCLAW_TOKEN: "",
        API_KEY: "",
      },
    });
    return { ...result, durationMs: Date.now() - startTime };
  }

  private spawnWithTimeout(
    cmd: string,
    args: string[],
    opts?: SpawnOptions
  ): Promise<Omit<ExecutionResult, "containerId" | "durationMs">> {
    return new Promise((resolve) => {
      let stdout = "";
      let stderr = "";
      let timedOut = false;

      const proc: ChildProcess = spawn(cmd, args, {
        ...opts,
        stdio: ["ignore", "pipe", "pipe"],
      });

      const timeout = setTimeout(() => {
        timedOut = true;
        proc.kill("SIGKILL");
      }, this.config.timeoutMs);

      proc.stdout?.on("data", (data: Buffer) => {
        stdout += data.toString();
        // Limit output size to prevent memory exhaustion
        if (stdout.length > 1024 * 1024) {
          proc.kill("SIGKILL");
        }
      });

      proc.stderr?.on("data", (data: Buffer) => {
        stderr += data.toString();
        if (stderr.length > 1024 * 1024) {
          proc.kill("SIGKILL");
        }
      });

      proc.on("close", (code) => {
        clearTimeout(timeout);
        resolve({
          exitCode: code ?? 1,
          stdout: stdout.slice(0, 65536),
          stderr: stderr.slice(0, 65536),
          timedOut,
        });
      });

      proc.on("error", (err) => {
        clearTimeout(timeout);
        resolve({
          exitCode: 1,
          stdout: "",
          stderr: err.message,
          timedOut: false,
        });
      });
    });
  }

  private checkBlockedCommand(command: string): string | null {
    const normalized = command.toLowerCase().trim();
    for (const blocked of this.config.blockedCommands) {
      if (normalized.includes(blocked.toLowerCase())) {
        return `Command matches blocked pattern: "${blocked}"`;
      }
    }

    // Check for path traversal
    if (/\.\.[/\\]/.test(command)) {
      return "Path traversal detected";
    }

    return null;
  }

  /**
   * Kill all active sandbox containers (for emergency shutdown).
   */
  async killAll(): Promise<void> {
    for (const id of this.activeContainers) {
      try {
        await this.spawnWithTimeout("docker", ["kill", id]);
      } catch {
        // Best effort
      }
    }
    this.activeContainers.clear();
  }

  getActiveContainerCount(): number {
    return this.activeContainers.size;
  }
}
