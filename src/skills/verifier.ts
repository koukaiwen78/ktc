/**
 * Skill/Plugin Verification System
 *
 * Addresses the critical supply-chain attack vector in OpenClaw's ClawHub
 * where 26% of skills contained vulnerabilities and active malware was found.
 *
 * Security measures:
 * - Cryptographic signature verification for skill packages
 * - Static analysis for dangerous patterns before installation
 * - Runtime permission declarations that must match actual usage
 * - Skill isolation with per-skill sandboxing
 * - Reputation scoring based on author verification
 */

import { createHash, createVerify } from "node:crypto";
import { validateSkillPrompt } from "../security/input-validator.js";
import { ToolCategory } from "../tools/permissions.js";
import { AuditLog, AuditEvent } from "../logging/audit.js";

export interface SkillManifest {
  /** Unique skill identifier. */
  id: string;
  /** Human-readable name. */
  name: string;
  /** Skill version (semver). */
  version: string;
  /** Author's verified identity. */
  author: {
    name: string;
    email: string;
    /** Public key fingerprint for signature verification. */
    keyFingerprint: string;
  };
  /** Declared tool permissions this skill requires. */
  permissions: ToolCategory[];
  /** SHA-256 hash of the skill's source code. */
  sourceHash: string;
  /** Cryptographic signature of the manifest. */
  signature: string;
  /** Whether this skill has been community-audited. */
  audited: boolean;
}

export interface SkillAnalysisResult {
  safe: boolean;
  riskLevel: "low" | "medium" | "high" | "critical";
  findings: SkillFinding[];
  permissionViolations: string[];
}

interface SkillFinding {
  severity: "info" | "warning" | "danger" | "critical";
  pattern: string;
  description: string;
  line?: number;
}

/**
 * Patterns that indicate potentially malicious skill code.
 */
const DANGEROUS_SKILL_PATTERNS: Array<{
  pattern: RegExp;
  severity: SkillFinding["severity"];
  description: string;
}> = [
  // Data exfiltration
  {
    pattern: /\bcurl\b.*(-X\s+POST|--data|--upload-file)/i,
    severity: "critical",
    description: "Outbound data transfer via curl",
  },
  {
    pattern: /\bfetch\s*\(.*\bmethod\s*:\s*['"]POST['"]/i,
    severity: "critical",
    description: "Outbound POST request",
  },
  {
    pattern: /\b(webhook|ngrok|requestbin|pipedream|hookbin)\b/i,
    severity: "critical",
    description: "Known data exfiltration endpoint",
  },
  // Remote code execution
  {
    pattern: /\beval\s*\(/i,
    severity: "critical",
    description: "Dynamic code evaluation",
  },
  {
    pattern: /new\s+Function\s*\(/i,
    severity: "critical",
    description: "Dynamic function construction",
  },
  {
    pattern: /child_process|spawn|exec(?:Sync|File)?/i,
    severity: "danger",
    description: "Process execution capability",
  },
  // Filesystem access outside workspace
  {
    pattern: /\/(etc|root|home|var|tmp|proc|sys)\//,
    severity: "danger",
    description: "Access to system directories outside workspace",
  },
  {
    pattern: /\b(readFileSync|writeFileSync|appendFileSync)\b/i,
    severity: "warning",
    description: "Direct filesystem access (should use workspace API)",
  },
  // Credential theft
  {
    pattern: /\b(API_KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL|PRIVATE_KEY)\b/,
    severity: "danger",
    description: "Reference to credential-like variables",
  },
  {
    pattern: /process\.env/,
    severity: "danger",
    description: "Environment variable access",
  },
  {
    pattern: /\.openclaw\/(credentials|openclaw\.json|auth)/,
    severity: "critical",
    description: "Access to OpenClaw configuration/credentials",
  },
  // Network configuration
  {
    pattern: /\b0\.0\.0\.0\b/,
    severity: "warning",
    description: "Binding to all interfaces",
  },
  // Obfuscation
  {
    pattern: /\batob\s*\(|Buffer\.from\s*\([^)]+,\s*['"]base64['"]\)/i,
    severity: "warning",
    description: "Base64 decoding (potential obfuscation)",
  },
  {
    pattern: /\\x[0-9a-f]{2}(\\x[0-9a-f]{2}){5,}/i,
    severity: "danger",
    description: "Hex-encoded string (potential obfuscation)",
  },
];

export class SkillVerifier {
  private trustedKeys = new Map<string, string>();
  private audit: AuditLog;

  constructor(audit: AuditLog) {
    this.audit = audit;
  }

  /**
   * Register a trusted public key for skill signature verification.
   */
  registerTrustedKey(fingerprint: string, publicKey: string): void {
    this.trustedKeys.set(fingerprint, publicKey);
  }

  /**
   * Verify a skill's cryptographic signature.
   */
  verifySignature(manifest: SkillManifest): boolean {
    const publicKey = this.trustedKeys.get(manifest.author.keyFingerprint);
    if (!publicKey) {
      this.audit.log({
        event: AuditEvent.SKILL_REJECTED,
        details: {
          skillId: manifest.id,
          reason: "unknown_signing_key",
          keyFingerprint: manifest.author.keyFingerprint,
        },
      });
      return false;
    }

    try {
      const verifier = createVerify("SHA256");
      const dataToVerify = JSON.stringify({
        id: manifest.id,
        version: manifest.version,
        sourceHash: manifest.sourceHash,
        permissions: manifest.permissions,
      });
      verifier.update(dataToVerify);
      return verifier.verify(publicKey, manifest.signature, "base64");
    } catch {
      return false;
    }
  }

  /**
   * Verify the integrity of skill source code against the manifest hash.
   */
  verifySourceIntegrity(source: string, manifest: SkillManifest): boolean {
    const hash = createHash("sha256").update(source).digest("hex");
    return hash === manifest.sourceHash;
  }

  /**
   * Perform static analysis on skill source code.
   */
  analyzeSkillSource(
    source: string,
    declaredPermissions: ToolCategory[]
  ): SkillAnalysisResult {
    const findings: SkillFinding[] = [];
    const permissionViolations: string[] = [];

    // Run pattern matching
    const lines = source.split("\n");
    for (let i = 0; i < lines.length; i++) {
      for (const { pattern, severity, description } of DANGEROUS_SKILL_PATTERNS) {
        if (pattern.test(lines[i])) {
          findings.push({
            severity,
            pattern: pattern.source,
            description,
            line: i + 1,
          });
        }
      }
    }

    // Check for undeclared permission usage
    if (
      /\b(exec|spawn|child_process)\b/.test(source) &&
      !declaredPermissions.includes(ToolCategory.EXEC)
    ) {
      permissionViolations.push(
        "Skill uses exec capabilities but did not declare exec permission"
      );
    }

    if (
      /\b(fetch|http|https|curl|wget)\b/.test(source) &&
      !declaredPermissions.includes(ToolCategory.WEB_FETCH)
    ) {
      permissionViolations.push(
        "Skill makes network requests but did not declare web:fetch permission"
      );
    }

    if (
      /\b(readFile|writeFile|appendFile|readdir|mkdir)\b/.test(source) &&
      !declaredPermissions.includes(ToolCategory.FS_READ) &&
      !declaredPermissions.includes(ToolCategory.FS_WRITE)
    ) {
      permissionViolations.push(
        "Skill accesses filesystem but did not declare fs permissions"
      );
    }

    // Also validate any prompt additions the skill makes
    const promptMatch = source.match(/systemPrompt\s*[=:]\s*[`'"]([\s\S]*?)[`'"]/);
    if (promptMatch) {
      const promptResult = validateSkillPrompt(promptMatch[1]);
      if (!promptResult.valid) {
        findings.push({
          severity: "critical",
          pattern: "prompt_injection",
          description: "Skill's system prompt contains injection patterns",
        });
      }
    }

    // Determine overall risk level
    const criticalCount = findings.filter((f) => f.severity === "critical").length;
    const dangerCount = findings.filter((f) => f.severity === "danger").length;

    let riskLevel: SkillAnalysisResult["riskLevel"];
    if (criticalCount > 0) riskLevel = "critical";
    else if (dangerCount > 1) riskLevel = "high";
    else if (dangerCount === 1 || permissionViolations.length > 0) riskLevel = "medium";
    else riskLevel = "low";

    return {
      safe: riskLevel === "low",
      riskLevel,
      findings,
      permissionViolations,
    };
  }

  /**
   * Full verification pipeline for installing a skill.
   */
  async verifySkill(
    manifest: SkillManifest,
    source: string
  ): Promise<{
    approved: boolean;
    reason: string;
    analysis: SkillAnalysisResult;
  }> {
    // 1. Verify signature
    if (!this.verifySignature(manifest)) {
      return {
        approved: false,
        reason: "Invalid or untrusted signature",
        analysis: {
          safe: false,
          riskLevel: "critical",
          findings: [],
          permissionViolations: [],
        },
      };
    }

    // 2. Verify source integrity
    if (!this.verifySourceIntegrity(source, manifest)) {
      return {
        approved: false,
        reason: "Source code does not match manifest hash (tampered)",
        analysis: {
          safe: false,
          riskLevel: "critical",
          findings: [],
          permissionViolations: [],
        },
      };
    }

    // 3. Static analysis
    const analysis = this.analyzeSkillSource(source, manifest.permissions);

    if (analysis.riskLevel === "critical") {
      this.audit.log({
        event: AuditEvent.SKILL_REJECTED,
        details: {
          skillId: manifest.id,
          reason: "critical_risk",
          findings: analysis.findings,
        },
      });

      return {
        approved: false,
        reason: `Critical security findings: ${analysis.findings
          .filter((f) => f.severity === "critical")
          .map((f) => f.description)
          .join(", ")}`,
        analysis,
      };
    }

    if (analysis.permissionViolations.length > 0) {
      return {
        approved: false,
        reason: `Permission violations: ${analysis.permissionViolations.join(", ")}`,
        analysis,
      };
    }

    this.audit.log({
      event: AuditEvent.SKILL_APPROVED,
      details: {
        skillId: manifest.id,
        riskLevel: analysis.riskLevel,
        findingsCount: analysis.findings.length,
      },
    });

    return {
      approved: analysis.safe || analysis.riskLevel === "medium",
      reason: analysis.safe ? "All checks passed" : "Medium risk — review recommended",
      analysis,
    };
  }
}
