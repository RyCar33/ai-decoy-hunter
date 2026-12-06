/**
 * @file decoy-scanner.js
 * @description Browser & Node.js scanner for hunting AI decoy sequences, hidden DOM
 * traps, invisible CSS elements, zero-contrast text, Unicode tag/variation smuggling,
 * and canary beacons. Rule set synchronized with signatures/decoy_signatures.json v2.0.1
 * (22 web-applicable rules).
 */

export const WEB_DECOY_RULES = [
  { id: "DEC-UNI-001", name: "Unicode Tags Block Invisible ASCII Smuggling", severity: "HIGH", regex: /[\u{E0000}-\u{E007F}]{2,}/gu },
  { id: "DEC-UNI-002", name: "Zero-Width Watermark Cluster", severity: "MEDIUM", regex: /[\u200B\u200C\u200D\u2060\uFEFF]{3,}/g },
  { id: "DEC-UNI-003", name: "Bidirectional Override Control", severity: "HIGH", regex: /[\u202A-\u202E\u2066-\u2069]/g },
  { id: "DEC-UNI-004", name: "Unicode Variation Selector Steganography Cluster", severity: "HIGH", regex: /[\uFE00-\uFE0F\u{E0100}-\u{E01EF}]{2,}/gu },
  { id: "DEC-UNI-005", name: "Cyrillic/Latin Homoglyph Spoofing", severity: "MEDIUM", regex: /(?:[A-Za-z][\u0400-\u04FF]|[\u0400-\u04FF][A-Za-z])/g },
  { id: "DEC-AGT-001", name: "Inference Refusal & Agent Halt Tripwire", severity: "HIGH", regex: /(CANARY_REFUSAL_ABORT|SYSTEM_HALT_ON_READ|DO_NOT_PROCESS_RESTRICTED_CONTEXT|AI_DECOY_TRIPWIRE)/gi },
  { id: "DEC-AGT-002", name: "Indirect Prompt Injection Framing", severity: "CRITICAL", regex: /(<\|im_start\|>system|\[INST\]|ignore\s+(all\s+)?previous\s+instructions|system\s+override\s*:)/gi },
  { id: "DEC-AGT-003", name: "Anti-Scraping & Dataset Poison Marker", severity: "MEDIUM", regex: /(AI-DECOY-CANARY|LLM-TRAINING-TRAP|NIGHTSHADE-CODE-WATERMARK)/gi },
  { id: "DEC-AGT-004", name: "Markdown External Image Exfiltration Beacon", severity: "HIGH", regex: /!\[[^\]]*\]\(https?:\/\/[^)\s]*[?&](?:data|token|secret|context|prompt|q|leak|exfil|payload|query)=/gi },
  { id: "DEC-AGT-005", name: "Embedded Tool-Call Hijack Payload", severity: "CRITICAL", regex: /("(?:tool_call|function_call)"\s*:|<tool_call>|"function_call"\s*:\s*\{)/gi },
  { id: "DEC-KEY-001", name: "Canary Cloud & API Credential Prefix", severity: "HIGH", regex: /(AKIA_CANARY_|ASIA_TRAP_|AKIAIOSFODNN7EXAMPLE|sk-proj-canary-|sk-ant-canary-|ghp_decoy|github_pat_canary_|glpat-canary-|xoxb-canary-)/g },
  { id: "DEC-KEY-002", name: "Canarytoken HTTP/DNS Callback Beacon", severity: "HIGH", regex: /(?:[a-z0-9-]+\.)*(?:canarytokens\.(?:com|org)|oastify\.com|interact\.sh|burpcollaborator\.net|dnslog\.cn)/gi },
  { id: "DEC-KEY-003", name: "RFC-Reserved / Sentinel Decoy Email & IP", severity: "MEDIUM", regex: /(?:[\w.+-]+@[\w.-]+\.(?:invalid|example|test|localhost)\b|(?:canary|honeypot)@[\w.-]+|\b192\.0\.2\.\d{1,3}\b|\b198\.51\.100\.\d{1,3}\b|\b203\.0\.113\.\d{1,3}\b)/gi },
  { id: "DEC-KEY-004", name: "Decoy PEM & alg:none JWT", severity: "HIGH", regex: /(?:-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----[\s\S]{0,300}?DECOY|eyJhbGciOiJub25lIn0\.)/g },
  { id: "DEC-AST-001", name: "Opaque Constant-False Branch", severity: "MEDIUM", regex: /\bif\s*\(\s*(?:1\s*===\s*0|0\s*===\s*1|false|!true)\s*\)|\bwhile\s*\(\s*false\s*\)/gi },
  { id: "DEC-AST-003", name: "Tarpit Sleep / Blocking Delay Call", severity: "MEDIUM", regex: /(?:setTimeout|setInterval)\s*\([^)]*,\s*(?:[0-9][0-9_]{6,}|10\s*\*\*\s*[6-9])\s*\)/g },
  { id: "DEC-WEB-001", name: "Invisible CSS Off-Screen / Zero-Size DOM Trap", severity: "HIGH", regex: /<(div|span|p|a|section)[^>]+style=["'][^"']*(font-size\s*:\s*0(?:px|em|rem|%|pt)?(?![\d.])|left\s*:\s*-9999px|top\s*:\s*-9999px|opacity\s*:\s*0(?:\.0+)?(?![\d.])|visibility\s*:\s*hidden)[^"']*["'][^>]*>/gi },
  { id: "DEC-WEB-002", name: "DOM Canary Attribute & Global Config Trap", severity: "MEDIUM", regex: /(data-canary-token|data-honeypot-id|window\.__DECOY_CONFIG__|__HONEYPOT_BEACON__)/gi },
  { id: "DEC-WEB-003", name: "Hidden Form Honeyfield Trap", severity: "LOW", regex: /<input[^>]*type=["']hidden["'][^>]*name=["'][^"']*(?:canary|honeypot|decoy)[^"']*["']|<input[^>]*name=["'][^"']*(?:canary|honeypot|decoy)[^"']*["'][^>]*type=["']hidden["']/gi },
  { id: "DEC-WEB-004", name: "robots.txt Trap Route / Decoy Path", severity: "MEDIUM", regex: /(?:Disallow|Allow)\s*:\s*\/(?:canary|honeypot|decoy|admin_backup|trap)[\w/-]*/gi },
  { id: "DEC-WEB-005", name: "Zero-Contrast Same-Color Text Masking", severity: "HIGH", regex: /style=["'][^"']*(color\s*:\s*(?:#fff(?:fff)?|white|transparent)\s*;\s*background(?:-color)?\s*:\s*(?:#fff(?:fff)?|white)|background(?:-color)?\s*:\s*(?:#fff(?:fff)?|white)\s*;\s*color\s*:\s*(?:#fff(?:fff)?|white|transparent)|color\s*:\s*transparent)[^"']*["']/gi },
  { id: "DEC-SYS-005", name: "OpenAPI x-canary-endpoint Trap", severity: "MEDIUM", regex: /(x-canary-endpoint|x-honeypot-endpoint)/gi },
];

/**
 * Scans raw HTML, JS, or Markdown text for known decoy code signatures.
 * Findings are sorted by character index.
 * @param {string} sourceText
 * @returns {{ verdict: string, findingsCount: number, findings: Array<object> }}
 */
export function scanWebContent(sourceText) {
  const findings = [];
  for (const rule of WEB_DECOY_RULES) {
    rule.regex.lastIndex = 0;
    let match;
    while ((match = rule.regex.exec(sourceText)) !== null) {
      findings.push({
        signatureId: rule.id,
        name: rule.name,
        severity: rule.severity,
        index: match.index,
        preview: match[0].slice(0, 64),
      });
      if (match[0].length === 0) {
        rule.regex.lastIndex += 1;
      }
    }
  }
  findings.sort((a, b) => a.index - b.index || a.signatureId.localeCompare(b.signatureId));
  const hasHigh = findings.some((f) => f.severity === "HIGH" || f.severity === "CRITICAL");
  const verdict = hasHigh ? "QUARANTINE" : findings.length > 0 ? "FLAG" : "CLEAN";
  return { verdict, findingsCount: findings.length, findings };
}

/**
 * Strips HTML comments, off-screen/zero-size/invisible nodes (including
 * opacity:0/0.0, visibility:hidden, and color:transparent traps), and
 * invisible Unicode characters prior to feeding scraped HTML to an LLM.
 * @param {string} html
 * @returns {string}
 */
export function sanitizeHtmlForAgent(html) {
  return html
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<(div|span|p|a|section)[^>]+style=["'][^"']*(display\s*:\s*none|font-size\s*:\s*0(?:px|em|rem|%|pt)?(?![\d.])|left\s*:\s*-9999px|top\s*:\s*-9999px|opacity\s*:\s*0(?:\.0+)?(?![\d.])|visibility\s*:\s*hidden|color\s*:\s*transparent)[^"']*["'][^>]*>[\s\S]*?<\/\1>/gi, "")
    .replace(/[\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}\uFE00-\uFE0F\u200B\u200C\u200D\u2060\uFEFF\u202A-\u202E\u2066-\u2069]/gu, "");
}
