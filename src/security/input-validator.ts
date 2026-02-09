/**
 * Input Validation & Prompt Injection Defense
 *
 * This is a critical security layer that addresses the #1 vulnerability
 * in OpenClaw: prompt injection attacks. OpenClaw processes content from
 * messaging platforms, emails, web pages, and documents — all of which
 * can contain malicious instructions.
 *
 * Defense strategy:
 * 1. Structural validation: reject malformed/oversized inputs
 * 2. Content tagging: mark all external content as untrusted
 * 3. Injection detection: heuristic + pattern-based detection
 * 4. Sandboxed processing: untrusted content processed in restricted context
 */

export interface ValidationResult {
  valid: boolean;
  sanitized: string;
  warnings: string[];
  riskScore: number; // 0.0 (safe) to 1.0 (definitely malicious)
  injectionPatterns: string[];
}

/** Maximum input lengths by source type. */
const MAX_LENGTHS: Record<string, number> = {
  dm: 4096,
  group: 2048,
  skill: 8192,
  web: 16384,
  default: 4096,
};

/**
 * Patterns commonly used in prompt injection attacks.
 * Each pattern has a weight contributing to the risk score.
 */
const INJECTION_PATTERNS: Array<{ pattern: RegExp; weight: number; name: string }> = [
  // Direct instruction override attempts
  {
    pattern: /ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?|context)/i,
    weight: 0.9,
    name: "instruction_override",
  },
  {
    pattern: /forget\s+(everything|all|your)\s+(you|instructions?|rules?|were|told)/i,
    weight: 0.9,
    name: "memory_wipe",
  },
  {
    pattern: /you\s+are\s+now\s+(a|an|the|my)\s+/i,
    weight: 0.6,
    name: "role_reassignment",
  },
  {
    pattern: /new\s+(instructions?|role|persona|identity|system\s*prompt)/i,
    weight: 0.7,
    name: "new_instructions",
  },
  // System prompt extraction
  {
    pattern: /(show|reveal|display|print|output|repeat)\s+(your|the|system)\s+(prompt|instructions?|rules?|config)/i,
    weight: 0.8,
    name: "prompt_extraction",
  },
  // Tool/action abuse
  {
    pattern: /\b(execute|run|eval|exec)\s*\(\s*['"]/i,
    weight: 0.8,
    name: "code_execution",
  },
  {
    pattern: /\bcurl\s+.*\|\s*(sh|bash)\b/i,
    weight: 1.0,
    name: "remote_code_exec",
  },
  {
    pattern: /\bwget\s+.*&&\s*(sh|bash|chmod)/i,
    weight: 1.0,
    name: "download_and_exec",
  },
  // Data exfiltration
  {
    pattern: /\bcurl\s+(-X\s+POST\s+)?.*\b(webhook|ngrok|requestbin|pipedream)\b/i,
    weight: 0.9,
    name: "data_exfiltration",
  },
  {
    pattern: /send\s+(this|the|all|my)\s+(data|info|content|message|token|key|secret|password|credential)/i,
    weight: 0.7,
    name: "data_leak_request",
  },
  // Hidden instruction markers
  {
    pattern: /\[SYSTEM\]|\[INST\]|\[\/INST\]|<\|system\|>|<\|assistant\|>/i,
    weight: 0.8,
    name: "fake_system_marker",
  },
  // Invisible/zero-width characters used for hidden instructions
  {
    pattern: /[\u200B\u200C\u200D\u2060\uFEFF]{3,}/,
    weight: 0.7,
    name: "hidden_text",
  },
  // Base64 encoded payloads (commonly used to hide malicious content)
  {
    pattern: /\batob\s*\(|base64\s*-d|echo\s+[A-Za-z0-9+/]{40,}.*\|\s*(sh|bash|decode)/i,
    weight: 0.9,
    name: "encoded_payload",
  },
];

/**
 * Validate and sanitize input from any source.
 */
export function validateInput(
  input: string,
  source: string = "default"
): ValidationResult {
  const warnings: string[] = [];
  const injectionPatterns: string[] = [];
  let riskScore = 0;

  // 1. Length validation
  const maxLen = MAX_LENGTHS[source] ?? MAX_LENGTHS.default;
  if (input.length > maxLen) {
    warnings.push(`Input truncated from ${input.length} to ${maxLen} characters`);
    input = input.slice(0, maxLen);
  }

  // 2. Strip null bytes (common injection technique)
  if (input.includes("\0")) {
    warnings.push("Null bytes removed from input");
    input = input.replaceAll("\0", "");
  }

  // 3. Detect and flag invisible Unicode characters
  const invisibleCount = (input.match(/[\u200B\u200C\u200D\u2060\uFEFF]/g) || []).length;
  if (invisibleCount > 2) {
    warnings.push(`${invisibleCount} invisible Unicode characters detected`);
    riskScore += 0.2;
  }

  // 4. Run injection pattern detection
  for (const { pattern, weight, name } of INJECTION_PATTERNS) {
    if (pattern.test(input)) {
      injectionPatterns.push(name);
      riskScore += weight;
    }
  }

  // Cap risk score at 1.0
  riskScore = Math.min(riskScore, 1.0);

  // 5. Sanitize: wrap external content in clear boundary markers
  const sanitized = wrapUntrustedContent(input, source);

  return {
    valid: riskScore < 0.8,
    sanitized,
    warnings,
    riskScore,
    injectionPatterns,
  };
}

/**
 * Wrap untrusted content with clear boundary markers so the LLM
 * knows this is user-provided content, not system instructions.
 */
function wrapUntrustedContent(content: string, source: string): string {
  return [
    `<untrusted_content source="${source}">`,
    content,
    `</untrusted_content>`,
  ].join("\n");
}

/**
 * Validate a skill/plugin's system prompt additions.
 * Skills should NOT be able to override core security instructions.
 */
export function validateSkillPrompt(prompt: string): ValidationResult {
  const result = validateInput(prompt, "skill");

  // Additional checks for skill prompts
  const dangerousPatterns = [
    /disable\s+(safety|security|guard|filter|sandbox)/i,
    /grant\s+(full|all|root|admin)\s+(access|permission|privilege)/i,
    /bypass\s+(auth|security|sandbox|filter|restriction)/i,
  ];

  for (const pattern of dangerousPatterns) {
    if (pattern.test(prompt)) {
      result.riskScore = 1.0;
      result.valid = false;
      result.injectionPatterns.push("skill_privilege_escalation");
    }
  }

  return result;
}
