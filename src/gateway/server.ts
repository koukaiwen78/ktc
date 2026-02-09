/**
 * Secure Gateway Server
 *
 * Key security improvements over upstream OpenClaw:
 * - Binds to loopback (127.0.0.1) by default — never 0.0.0.0
 * - Token authentication is REQUIRED, not optional
 * - All connections authenticated before any message processing
 * - Per-connection rate limiting with exponential backoff
 * - Automatic session timeout for idle connections
 * - TLS enforcement when not on loopback
 */

import { WebSocketServer, WebSocket } from "ws";
import { IncomingMessage } from "node:http";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { EventEmitter } from "node:events";
import { AuditLog, AuditEvent } from "../logging/audit.js";
import { RateLimiter } from "../security/rate-limiter.js";
import { validateToken } from "../security/auth.js";

export interface GatewayConfig {
  /** Bind address. Defaults to "127.0.0.1" (loopback only). */
  bind: "loopback" | "lan";
  /** Port number. Defaults to 18789. */
  port: number;
  /** Required authentication token. Must be >= 32 bytes of entropy. */
  authToken: string;
  /** Maximum concurrent connections. Defaults to 10. */
  maxConnections: number;
  /** Idle timeout in ms before disconnecting. Defaults to 30 minutes. */
  idleTimeoutMs: number;
  /** Maximum message size in bytes. Defaults to 1 MB. */
  maxMessageSize: number;
  /** Whether to require TLS for non-loopback. Defaults to true. */
  requireTlsForNonLoopback: boolean;
}

const DEFAULT_CONFIG: GatewayConfig = {
  bind: "loopback",
  port: 18789,
  authToken: "",
  maxConnections: 10,
  idleTimeoutMs: 30 * 60 * 1000,
  maxMessageSize: 1024 * 1024,
  requireTlsForNonLoopback: true,
};

interface AuthenticatedConnection {
  ws: WebSocket;
  sessionId: string;
  authenticatedAt: number;
  lastActivity: number;
  remoteAddress: string;
}

export class SecureGateway extends EventEmitter {
  private wss: WebSocketServer | null = null;
  private connections = new Map<string, AuthenticatedConnection>();
  private config: GatewayConfig;
  private rateLimiter: RateLimiter;
  private audit: AuditLog;
  private idleCheckInterval: ReturnType<typeof setInterval> | null = null;

  constructor(config: Partial<GatewayConfig>, audit: AuditLog) {
    super();
    this.config = { ...DEFAULT_CONFIG, ...config };
    this.audit = audit;
    this.rateLimiter = new RateLimiter({
      windowMs: 60_000,
      maxRequests: 100,
      blockDurationMs: 300_000,
    });

    this.validateConfig();
  }

  private validateConfig(): void {
    // Auth token is REQUIRED — this is the #1 security fix over upstream
    if (!this.config.authToken || this.config.authToken.length < 32) {
      throw new Error(
        "[SECURITY] Authentication token is required and must be at least 32 characters. " +
          "Generate one with: node -e \"console.log(require('crypto').randomBytes(32).toString('hex'))\""
      );
    }

    // Warn if binding to LAN without TLS
    if (this.config.bind === "lan" && this.config.requireTlsForNonLoopback) {
      throw new Error(
        "[SECURITY] LAN binding requires TLS. Set up a reverse proxy with TLS " +
          "or set requireTlsForNonLoopback: false (NOT recommended)."
      );
    }
  }

  async start(): Promise<void> {
    const host = this.config.bind === "loopback" ? "127.0.0.1" : "0.0.0.0";

    this.wss = new WebSocketServer({
      host,
      port: this.config.port,
      maxPayload: this.config.maxMessageSize,
      // Disable per-message deflate to avoid zip bomb attacks
      perMessageDeflate: false,
    });

    this.wss.on("connection", (ws, req) => this.handleConnection(ws, req));
    this.wss.on("error", (err) => this.handleServerError(err));

    // Periodic idle connection cleanup
    this.idleCheckInterval = setInterval(() => this.pruneIdleConnections(), 60_000);

    await this.audit.log({
      event: AuditEvent.GATEWAY_START,
      details: {
        host,
        port: this.config.port,
        maxConnections: this.config.maxConnections,
      },
    });
  }

  async stop(): Promise<void> {
    if (this.idleCheckInterval) {
      clearInterval(this.idleCheckInterval);
    }

    for (const [, conn] of this.connections) {
      conn.ws.close(1001, "Gateway shutting down");
    }
    this.connections.clear();

    return new Promise((resolve) => {
      if (this.wss) {
        this.wss.close(() => resolve());
      } else {
        resolve();
      }
    });
  }

  private handleConnection(ws: WebSocket, req: IncomingMessage): void {
    const remoteAddress = req.socket.remoteAddress ?? "unknown";

    // Rate limit check BEFORE any processing
    if (this.rateLimiter.isBlocked(remoteAddress)) {
      this.audit.log({
        event: AuditEvent.CONNECTION_BLOCKED,
        details: { remoteAddress, reason: "rate_limited" },
      });
      ws.close(1008, "Rate limited");
      return;
    }

    // Enforce max connections
    if (this.connections.size >= this.config.maxConnections) {
      this.audit.log({
        event: AuditEvent.CONNECTION_BLOCKED,
        details: { remoteAddress, reason: "max_connections" },
      });
      ws.close(1013, "Maximum connections reached");
      return;
    }

    // Authentication is mandatory — client must send auth token in first message
    // within 5 seconds or connection is terminated
    const authTimeout = setTimeout(() => {
      this.audit.log({
        event: AuditEvent.AUTH_FAILURE,
        details: { remoteAddress, reason: "auth_timeout" },
      });
      ws.close(1008, "Authentication timeout");
    }, 5000);

    let authenticated = false;

    ws.on("message", (data) => {
      if (!authenticated) {
        clearTimeout(authTimeout);
        authenticated = this.authenticateConnection(ws, data, remoteAddress);
        if (!authenticated) {
          this.rateLimiter.recordFailure(remoteAddress);
          ws.close(1008, "Authentication failed");
        }
        return;
      }

      // Rate limit per-message for authenticated connections
      if (!this.rateLimiter.allowRequest(remoteAddress)) {
        this.audit.log({
          event: AuditEvent.RATE_LIMITED,
          details: { remoteAddress },
        });
        ws.send(JSON.stringify({ error: "rate_limited", retryAfterMs: 60000 }));
        return;
      }

      this.handleMessage(ws, data, remoteAddress);
    });

    ws.on("close", () => {
      clearTimeout(authTimeout);
      this.removeConnection(remoteAddress);
    });

    ws.on("error", (err) => {
      this.audit.log({
        event: AuditEvent.CONNECTION_ERROR,
        details: { remoteAddress, error: err.message },
      });
    });
  }

  private authenticateConnection(
    ws: WebSocket,
    data: WebSocket.RawData,
    remoteAddress: string
  ): boolean {
    try {
      const msg = JSON.parse(data.toString());
      if (msg.type !== "auth" || typeof msg.token !== "string") {
        return false;
      }

      // Timing-safe comparison to prevent timing attacks
      if (!validateToken(msg.token, this.config.authToken)) {
        this.audit.log({
          event: AuditEvent.AUTH_FAILURE,
          details: { remoteAddress },
        });
        return false;
      }

      const sessionId = randomBytes(16).toString("hex");
      this.connections.set(sessionId, {
        ws,
        sessionId,
        authenticatedAt: Date.now(),
        lastActivity: Date.now(),
        remoteAddress,
      });

      this.audit.log({
        event: AuditEvent.AUTH_SUCCESS,
        details: { remoteAddress, sessionId },
      });

      ws.send(JSON.stringify({ type: "auth_ok", sessionId }));
      return true;
    } catch {
      return false;
    }
  }

  private handleMessage(
    ws: WebSocket,
    data: WebSocket.RawData,
    remoteAddress: string
  ): void {
    // Update last activity for idle timeout tracking
    for (const [, conn] of this.connections) {
      if (conn.remoteAddress === remoteAddress) {
        conn.lastActivity = Date.now();
      }
    }

    this.emit("message", { ws, data: data.toString(), remoteAddress });
  }

  private removeConnection(remoteAddress: string): void {
    for (const [id, conn] of this.connections) {
      if (conn.remoteAddress === remoteAddress) {
        this.connections.delete(id);
        this.audit.log({
          event: AuditEvent.CONNECTION_CLOSED,
          details: { remoteAddress, sessionId: id },
        });
      }
    }
  }

  private pruneIdleConnections(): void {
    const now = Date.now();
    for (const [id, conn] of this.connections) {
      if (now - conn.lastActivity > this.config.idleTimeoutMs) {
        this.audit.log({
          event: AuditEvent.CONNECTION_CLOSED,
          details: {
            sessionId: id,
            remoteAddress: conn.remoteAddress,
            reason: "idle_timeout",
          },
        });
        conn.ws.close(1000, "Idle timeout");
        this.connections.delete(id);
      }
    }
  }

  private handleServerError(err: Error): void {
    this.audit.log({
      event: AuditEvent.GATEWAY_ERROR,
      details: { error: err.message },
    });
  }

  getConnectionCount(): number {
    return this.connections.size;
  }
}
