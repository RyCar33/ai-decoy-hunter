"""Exporters converting canonical decoy signatures into YARA (.yar) and Sigma (.yml) detection rules."""

from __future__ import annotations

import re
from typing import Any, Dict, List


def _yara_modifiers(sig: Dict[str, Any], raw_pat: str) -> tuple[str, List[str]]:
    """Strip leading inline flag groups and map them to YARA modifiers."""
    modifiers: List[str] = []
    match = re.match(r"^\(\?([ims]+)\)", raw_pat)
    if match:
        inline = match.group(1)
        raw_pat = raw_pat[match.end():]
        if "i" in inline:
            modifiers.append("nocase")
        if "s" in inline:
            modifiers.append("dotall")
    flag_str = sig.get("flags", "")
    if "i" in flag_str and "nocase" not in modifiers:
        modifiers.append("nocase")
    if "s" in flag_str and "dotall" not in modifiers:
        modifiers.append("dotall")
    return raw_pat, modifiers


def export_to_yara(signatures: List[Dict[str, Any]]) -> str:
    """Generates a YARA rule bundle from regex-based decoy signatures.

    Rules whose patterns contain Python ``\\u``/``\\U`` codepoint escapes are
    skipped because YARA's PCRE engine rejects them; the skipped rule IDs are
    documented in the header comment. Slashes are escaped with a negative
    lookbehind so pre-escaped ``\\/`` sequences are preserved.
    """
    skipped: List[str] = []
    rule_blocks: List[str] = []
    for sig in signatures:
        if sig.get("detection_type", "regex") != "regex":
            continue
        if "\\u" in sig["pattern"] or "\\U" in sig["pattern"]:
            skipped.append(sig["id"])
            continue
        rule_name = re.sub(r"[^A-Za-z0-9_]", "_", f"{sig['id']}_{sig['name']}")
        raw_pat, modifiers = _yara_modifiers(sig, sig["pattern"])
        escaped_pat = re.sub(r"(?<!\\)/", r"\\/", raw_pat)
        mod_str = (" " + " ".join(modifiers)) if modifiers else ""
        desc = sig.get("description", "").replace('"', "'")

        rule_blocks.extend([
            f"rule {rule_name} {{",
            "    meta:",
            f'        id = "{sig["id"]}"',
            f'        category = "{sig["category"]}"',
            f'        severity = "{sig["severity"]}"',
            f'        description = "{desc}"',
            "    strings:",
            f"        $decoy_seq = /{escaped_pat}/{mod_str}",
            "    condition:",
            "        $decoy_seq",
            "}",
            "",
        ])

    header = [
        "/*",
        " * Auto-generated YARA ruleset from ai-decoy-hunter signatures",
        " *",
        " * Skipped Unicode codepoint rules (Python \\u/\\U escapes are not",
        " * valid in YARA PCRE regexes; these rules are enforced by the",
        " * Python and web scanners instead):",
    ]
    if skipped:
        for rule_id in skipped:
            header.append(f" *   - {rule_id}")
    else:
        header.append(" *   (none)")
    header.extend([" */", ""])
    return "\n".join(header + rule_blocks)


def export_to_sigma(signatures: List[Dict[str, Any]]) -> str:
    """Generates a multi-document Sigma YAML detection ruleset for SIEM ingestion."""
    docs: List[str] = []
    sev_map = {
        "LOW": "low",
        "MEDIUM": "medium",
        "HIGH": "high",
        "CRITICAL": "critical",
    }
    for sig in signatures:
        if sig.get("detection_type", "regex") != "regex":
            continue
        title = sig["name"].replace('"', "'")
        desc = sig.get("description", "").replace('"', "'")
        pat = sig["pattern"].replace("\\", "\\\\").replace('"', '\\"')
        level = sev_map.get(sig["severity"], "medium")
        docs.extend([
            "---",
            f'title: "{title}"',
            f'id: "{sig["id"].lower()}"',
            "status: stable",
            f'description: "{desc}"',
            "logsource:",
            "    category: application",
            "detection:",
            "    selection:",
            f'        payload|re: "{pat}"',
            "    condition: selection",
            f"level: {level}",
            "tags:",
            f'    - decoy.{sig["category"].lower()}',
        ])
    return "\n".join(docs) + "\n"
