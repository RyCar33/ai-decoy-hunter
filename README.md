# AI Decoy Hunter (`ai-decoy-hunter`) — v2.0.1

A comprehensive multi-ecosystem signature library, rule exporter, and defensive hunting toolkit designed to detect, classify, and quarantine **AI decoy code sequences**, **canary credentials**, **Unicode steganography traps**, **indirect prompt/tool injections**, **AST dead-code tarpits**, and **Web/SQL/Linux deception artifacts**.

## Repository Architecture

```text
ai-decoy-hunter/
├── signatures/
│   └── decoy_signatures.json     # 31 canonical machine-readable rules (DEC-*)
├── python/
│   ├── decoy_hunter/
│   │   ├── __init__.py
│   │   ├── scanner.py            # Regex, Unicode, entropy & 4-rule Python AST engine
│   │   ├── exporters.py          # YARA (.yar) & Sigma (.yml) rule compiler
│   │   └── cli.py                # CLI entrypoint (`decoy-hunter`)
│   ├── tests/
│   │   └── test_decoy_hunter.py  # Comprehensive unit test suite
│   ├── pyproject.toml
│   └── requirements.txt
├── agents/
│   ├── agent_guardrail.py        # Pre-flight MCP / AI Agent text & structured JSON guardrail
│   └── AGENTS.md                 # Agent operational policy manifest
├── linux/
│   ├── hunt_decoys.sh            # POSIX/Bash CLI scanner for servers & repos
│   └── Dockerfile                # Containerized scanner image
├── json/
│   ├── decoy_rule.schema.json    # JSON Schema (Draft 2020-12) for rule validation
│   └── sample_scan_report.json   # Standard JSON output report format
├── web/
│   ├── decoy-scanner.js          # ES Module for Browser & Node.js DOM/script scanning
│   └── package.json
├── sql/
│   └── hunt_sql_decoys.sql       # SQL queries for canary rows, bait tables & text traps
├── exports/
│   ├── decoy_signatures.yar      # Pre-compiled YARA ruleset
│   └── decoy_signatures_sigma.yml# Pre-compiled Sigma SIEM ruleset
└── .github/workflows/ci.yml      # GitHub Actions CI pipeline
```

## Decoy Taxonomy (31 Signatures)

| ID Range | Category | Primary Targets | Coverage |
| :--- | :--- | :--- | :--- |
| `DEC-UNI-001` – `005` | Unicode Steganography | All | Unicode Tags (`U+E0000`–`U+E007F`), zero-width clusters, BiDi overrides, Variation Selectors (`U+FE00`–`U+FE0F`, `U+E0100`–`U+E01EF`), Cyrillic/Latin homoglyphs |
| `DEC-AGT-001` – `005` | Agent Prompt Tripwires | Agents, Code, Web, SQL | Refusal abort signals, `<\|im_start\|>system` / `[INST]` framing, anti-training traps, Markdown image exfiltration beacons, embedded `"tool_call"` hijacks |
| `DEC-KEY-001` – `005` | Canary Credentials & Beacons | All | Cloud/API canary keys (`AKIA_CANARY_*`, `sk-proj-canary-*`, `sk-ant-canary-*`, `ghp_decoy*`), OAST/Canarytoken callbacks, RFC-reserved IPs/emails, decoy PEMs & `alg:none` JWTs, canary DB URIs |
| `DEC-AST-001` – `006` | AST Dead-Code & Tarpits | Python, Linux, Web | Opaque `if 1 == 0:` branches, no-op hashing loops, `sleep(999999)` tarpits, AST unused high-entropy literals, unreachable post-`return`/`raise` blocks, `decoy_*` stub functions |
| `DEC-WEB-001` – `005` | Web & DOM Deception | Web, Agents | Off-screen (`left:-9999px`) / zero-size CSS traps, `data-canary-token`, hidden form honeyfields, `robots.txt` trap routes, zero-contrast white-on-white text |
| `DEC-SYS-001` – `005` | SQL & Linux System Decoys | SQL, Linux, JSON | Sentinel IDs (`00000000-...`), `is_canary = 1`, bait SQL tables (`admin_backup_keys`), bait SSH/kubeconfig markers, cron sentinels, OpenAPI `x-canary-endpoint` |

## Quick Start

### 1. Python CLI, Custom Rules & SIEM Exports
```bash
# Scan a directory across all ecosystems
PYTHONPATH=python python3 -m decoy_hunter.cli --surface all ./target_repo

# Merge organization-specific canary rules with the core library
PYTHONPATH=python python3 -m decoy_hunter.cli --custom-signatures org_rules.json ./target_repo

# Export to YARA or Sigma
PYTHONPATH=python python3 -m decoy_hunter.cli --export-yara custom.yar
PYTHONPATH=python python3 -m decoy_hunter.cli --export-sigma custom_sigma.yml
```

### 2. AI Agent / MCP Structured Payload Guardrail
```python
from agents.agent_guardrail import AgentDecoyGuardrail

guardrail = AgentDecoyGuardrail(block_on_quarantine=True)
decision = guardrail.inspect_structured_data("mcp_sql_query", tool_json_payload)
if not decision["allowed"]:
    raise RuntimeError(f"Blocked tainted MCP response: {decision['findings']}")
```

### 3. Linux Shell Scanner
```bash
bash linux/hunt_decoys.sh /path/to/scripts
```

### 4. Web / Node.js Scanner
```javascript
import { scanWebContent, sanitizeHtmlForAgent } from "./web/decoy-scanner.js";
const report = scanWebContent(rawHtml);
const safeHtml = sanitizeHtmlForAgent(rawHtml);
```

### 5. SQL Database Audit
Run `sql/hunt_sql_decoys.sql` against PostgreSQL, MySQL, or Snowflake catalogs to surface bait tables, views, canary columns, and sentinel rows.
