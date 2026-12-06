# Changelog

## 2.0.1 — 2026-12-06

Security and correctness audit release (AUD-01 through AUD-11):

- **AUD-01 (YARA exporter):** rules containing Python `\u`/`\U` codepoint
  escapes are skipped from YARA emission and documented in the `.yar` header
  comment; slashes are escaped with a negative lookbehind (`(?<!\\)/`) so
  pre-escaped sequences survive; inline `(?i)`/`(?s)` flags map to YARA
  `nocase`/`dotall` modifiers.
- **AUD-02 (DEC-WEB-001):** `font-size:0` matching is decimal-safe —
  `font-size:0.5em` no longer false-positives, while `font-size:0px`,
  `opacity:0.0`, and `visibility:hidden` traps are caught.
- **AUD-03 (agent guardrail):** `inspect_structured_data()` now inspects and
  sanitizes dictionary keys as well as values, traverses tuples and sets, and
  supports `raise_on_block=True` raising `DecoyQuarantineError`.
- **AUD-04 (packaging):** the signature library is bundled as package data
  (`decoy_hunter/data/decoy_signatures.json`) with fallback resolution in the
  scanner, and `python/README.md` was added so `pip install ./python` works.
- **AUD-05 (path scanning):** missing scan targets raise `FileNotFoundError`
  (CLI exit code 2); binary files are skipped by extension and null-byte
  detection; `.git`, `__pycache__`, `node_modules`, and `.venv` are ignored.
- **AUD-06 (AST visitor):** added `visit_AnnAssign`, `visit_While`,
  `visit_For`, `visit_AsyncFor`, `visit_With`, `visit_AsyncWith`, and
  `visit_Try`; constant-false detection covers `if not True` and inequality
  comparisons (`1 != 1`); tarpit loops and sleeps are detected; all AST
  previews are escaped.
- **AUD-07 (signatures):** DEC-SYS-001 covers negative sentinel IDs (-999,
  -1); DEC-KEY-004 covers header-only `alg:none` JWTs; DEC-WEB-005 matches
  both CSS property orders; DEC-AGT-005 covers multi-key `function_call`
  objects; `validate_signature()` runs on load and merge.
- **AUD-08 (web scanner):** `WEB_DECOY_RULES` expanded from 11 to 22
  web-applicable rules, findings sorted by character index, and
  `sanitizeHtmlForAgent()` strips `opacity:0`/`0.0`, `visibility:hidden`,
  and `color:transparent` nodes; decimal CSS non-regression check added.
- **AUD-09 (SQL):** system schemas (`information_schema`, `pg_catalog`,
  `mysql`, `performance_schema`, `sys`) excluded from catalog queries;
  Query 3 WHERE conditions synchronized 1:1 with CASE branches.
- **AUD-10 (shell scanner):** `grep -I` binary skipping, extended
  `--exclude-dir` flags, null-byte filtering in the Unicode pass, and
  `--fail-on-findings` forwarded to the Python CLI.
- **AUD-11 (repository):** added `linux/Dockerfile`,
  `.github/workflows/ci.yml`, `.gitignore`, this changelog, and generated
  `exports/decoy_signatures.yar`; version metadata unified to 2.0.1.

Also in this release: deterministic finding ordering by
`(file_path, line, column, signature_id)`, per-rule-per-line deduplication,
safe matched previews, strict JSON Schema (`additionalProperties: false`,
`targets` `minItems: 1`), and CLI exit semantics (0 clean, 1 findings with
`--fail-on-findings`, 2 operational errors).

## 2.0.0

Initial multi-ecosystem release: 31 DEC-* signatures across Unicode
steganography, agent prompt tripwires, canary credentials and beacons, AST
dead-code tarpits, web DOM deception, and SQL/Linux system decoys; Python
CLI and AST scanner, YARA/Sigma exporters, agent guardrail, web scanner,
Linux shell scanner, and SQL audit queries.
