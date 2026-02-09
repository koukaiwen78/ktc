/**
 * Rate Limiter
 *
 * Sliding window rate limiter with exponential backoff for repeated violations.
 * Prevents abuse of the gateway and individual channels.
 */

export interface RateLimiterConfig {
  /** Time window in milliseconds. */
  windowMs: number;
  /** Maximum requests per window. */
  maxRequests: number;
  /** Duration to block after exceeding limits. */
  blockDurationMs: number;
  /** Maximum block duration after repeated violations. */
  maxBlockDurationMs?: number;
}

interface ClientState {
  requests: number[];
  blockedUntil: number;
  violations: number;
}

export class RateLimiter {
  private clients = new Map<string, ClientState>();
  private config: Required<RateLimiterConfig>;
  private cleanupInterval: ReturnType<typeof setInterval>;

  constructor(config: RateLimiterConfig) {
    this.config = {
      maxBlockDurationMs: 3600_000, // 1 hour max
      ...config,
    };

    // Periodic cleanup of stale entries
    this.cleanupInterval = setInterval(() => this.cleanup(), 60_000);
  }

  /**
   * Check if a request from this client should be allowed.
   * Returns true if allowed, false if rate limited.
   */
  allowRequest(clientId: string): boolean {
    const now = Date.now();
    const state = this.getOrCreateState(clientId);

    // Check if currently blocked
    if (state.blockedUntil > now) {
      return false;
    }

    // Slide the window: remove old timestamps
    const windowStart = now - this.config.windowMs;
    state.requests = state.requests.filter((t) => t > windowStart);

    // Check if under limit
    if (state.requests.length >= this.config.maxRequests) {
      // Apply block with exponential backoff
      const backoffMultiplier = Math.min(
        Math.pow(2, state.violations),
        this.config.maxBlockDurationMs / this.config.blockDurationMs
      );
      state.blockedUntil = now + this.config.blockDurationMs * backoffMultiplier;
      state.violations++;
      return false;
    }

    state.requests.push(now);
    return true;
  }

  /**
   * Check if a client is currently blocked (without counting a new request).
   */
  isBlocked(clientId: string): boolean {
    const state = this.clients.get(clientId);
    if (!state) return false;
    return state.blockedUntil > Date.now();
  }

  /**
   * Record a security-relevant failure (e.g., auth failure).
   * Applies stricter limits than normal rate limiting.
   */
  recordFailure(clientId: string): void {
    const state = this.getOrCreateState(clientId);
    state.violations++;

    // Exponential backoff: 5s, 10s, 20s, 40s, ...
    const backoffMs = Math.min(
      5000 * Math.pow(2, state.violations - 1),
      this.config.maxBlockDurationMs
    );
    state.blockedUntil = Date.now() + backoffMs;
  }

  private getOrCreateState(clientId: string): ClientState {
    let state = this.clients.get(clientId);
    if (!state) {
      state = { requests: [], blockedUntil: 0, violations: 0 };
      this.clients.set(clientId, state);
    }
    return state;
  }

  private cleanup(): void {
    const now = Date.now();
    const staleThreshold = now - this.config.windowMs * 2;

    for (const [id, state] of this.clients) {
      const hasRecentActivity = state.requests.some((t) => t > staleThreshold);
      const isBlocked = state.blockedUntil > now;

      if (!hasRecentActivity && !isBlocked) {
        this.clients.delete(id);
      }
    }
  }

  destroy(): void {
    clearInterval(this.cleanupInterval);
  }
}
