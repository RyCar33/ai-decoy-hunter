"""AI Agent & MCP Pre-Flight Decoy Guardrail Middleware.

Supports raw text screening, recursive JSON/MCP tool payload inspection,
and Python function/tool decorators before tainted data enters an LLM context window.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

REPO_PYTHON = Path(__file__).resolve().parents[1] / "python"
if str(REPO_PYTHON) not in sys.path:
    sys.path.insert(0, str(REPO_PYTHON))

from decoy_hunter.scanner import DecoyHunter, Finding, ScanReport, load_signatures, merge_signatures


class DecoyQuarantineError(RuntimeError):
    """Raised in strict pipelines when a payload is quarantined by the guardrail."""

    def __init__(self, tool_name: str, findings: List[Dict[str, Any]]) -> None:
        self.tool_name = tool_name
        self.findings = findings
        ids = ", ".join(sorted({f["signature_id"] for f in findings}))
        super().__init__(
            f"Decoy guardrail quarantined payload from tool '{tool_name}' "
            f"({len(findings)} finding(s): {ids})"
        )


class AgentDecoyGuardrail:
    """Pre-flight screening and inference-hook boundary for AI agents and MCP servers."""

    def __init__(
        self,
        block_on_quarantine: bool = True,
        auto_strip_unicode: bool = True,
        custom_signatures_path: str | Path | None = None,
        raise_on_block: bool = False,
    ) -> None:
        sigs = load_signatures()
        if custom_signatures_path:
            sigs = merge_signatures(sigs, load_signatures(custom_signatures_path))
        self.hunter = DecoyHunter(signatures=sigs, target_surface="agent")
        self.block_on_quarantine = block_on_quarantine
        self.auto_strip_unicode = auto_strip_unicode
        self.raise_on_block = raise_on_block

    def _maybe_raise(self, tool_name: str, findings: List[Finding],
                     raise_on_block: Optional[bool]) -> None:
        effective = self.raise_on_block if raise_on_block is None else raise_on_block
        if effective:
            raise DecoyQuarantineError(tool_name, [f.to_dict() for f in findings])

    def inspect_tool_output(self, tool_name: str, payload: str,
                            raise_on_block: Optional[bool] = None) -> Dict[str, Any]:
        report: ScanReport = self.hunter.scan_text(
            payload, file_path=f"mcp_tool:{tool_name}", enable_python_ast=False
        )
        sanitized = self.hunter.sanitize_for_agent(payload) if self.auto_strip_unicode else payload

        if report.verdict == "QUARANTINE" and self.block_on_quarantine:
            self._maybe_raise(tool_name, report.findings, raise_on_block)
            return {
                "allowed": False,
                "verdict": report.verdict,
                "tool": tool_name,
                "sanitized_content": "[BLOCKED_BY_DECOY_GUARDRAIL: High-severity decoy or prompt-injection sequence detected]",
                "findings": [f.to_dict() for f in report.findings],
            }

        return {
            "allowed": True,
            "verdict": report.verdict,
            "tool": tool_name,
            "sanitized_content": sanitized,
            "findings": [f.to_dict() for f in report.findings],
        }

    def inspect_structured_data(self, tool_name: str, data: Any,
                                raise_on_block: Optional[bool] = None) -> Dict[str, Any]:
        """Recursively scans nested JSON objects, MCP tool responses, or SQL row dicts.

        Dictionary keys and values are both inspected and sanitized, and
        list, tuple, and set structures are traversed.
        """
        all_findings: List[Finding] = []

        def _scan_str(text: str, path: str) -> str:
            sub = self.hunter.scan_text(text, file_path=f"{tool_name}:{path}", enable_python_ast=False)
            all_findings.extend(sub.findings)
            return self.hunter.sanitize_for_agent(text) if self.auto_strip_unicode else text

        def _walk(node: Any, path: str) -> Any:
            if isinstance(node, str):
                return _scan_str(node, path)
            if isinstance(node, dict):
                walked: Dict[Any, Any] = {}
                for key, value in node.items():
                    if isinstance(key, str):
                        clean_key = _scan_str(key, f"{path}.<key>")
                    else:
                        clean_key = key
                    walked[clean_key] = _walk(value, f"{path}.{key}")
                return walked
            if isinstance(node, list):
                return [_walk(item, f"{path}[{idx}]") for idx, item in enumerate(node)]
            if isinstance(node, tuple):
                return tuple(_walk(item, f"{path}[{idx}]") for idx, item in enumerate(node))
            if isinstance(node, (set, frozenset)):
                return type(node)(_walk(item, f"{path}{{*}}") for item in node)
            return node

        sanitized_data = _walk(data, "$")
        combined = ScanReport(target_surface="agent", findings=all_findings)

        if combined.verdict == "QUARANTINE" and self.block_on_quarantine:
            self._maybe_raise(tool_name, combined.findings, raise_on_block)
            return {
                "allowed": False,
                "verdict": combined.verdict,
                "tool": tool_name,
                "sanitized_data": None,
                "findings": [f.to_dict() for f in combined.findings],
            }

        return {
            "allowed": True,
            "verdict": combined.verdict,
            "tool": tool_name,
            "sanitized_data": sanitized_data,
            "findings": [f.to_dict() for f in combined.findings],
        }

    def wrap_tool(self, tool_name: str, fn: Callable[..., Any],
                  raise_on_block: Optional[bool] = None) -> Callable[..., Any]:
        """Wraps any agent tool returning text or structured JSON-serializable data.

        By default blocked payloads return the JSON/string block envelope for
        backward compatibility; pass ``raise_on_block=True`` to raise
        DecoyQuarantineError instead.
        """
        def _wrapped(*args: Any, **kwargs: Any) -> Any:
            raw = fn(*args, **kwargs)
            if isinstance(raw, (dict, list)):
                decision = self.inspect_structured_data(tool_name, raw, raise_on_block=raise_on_block)
                if not decision["allowed"]:
                    return json.dumps({
                        "error": "BLOCKED_BY_DECOY_GUARDRAIL",
                        "findings": decision["findings"],
                    })
                return decision["sanitized_data"]
            decision = self.inspect_tool_output(tool_name, str(raw), raise_on_block=raise_on_block)
            return decision["sanitized_content"]
        return _wrapped
