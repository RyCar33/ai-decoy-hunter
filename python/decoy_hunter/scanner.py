"""Core scanning engine combining regex rules, Unicode steganography checks, and Python AST dead-code/decoy detection."""

from __future__ import annotations

import ast
import json
import math
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional


def _default_signatures_path() -> Path:
    """Resolve the canonical signatures file.

    Prefers the repository layout (``<repo>/signatures/decoy_signatures.json``)
    and falls back to the copy bundled as package data
    (``decoy_hunter/data/decoy_signatures.json``) so an installed wheel works
    outside the repository tree.
    """
    repo_path = Path(__file__).resolve().parents[2] / "signatures" / "decoy_signatures.json"
    if repo_path.is_file():
        return repo_path
    return Path(__file__).resolve().parent / "data" / "decoy_signatures.json"


DEFAULT_SIGNATURES_PATH = _default_signatures_path()

VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
VALID_TARGETS = {"python", "linux", "json", "web", "sql", "agent", "all"}
VALID_DETECTION_TYPES = {"regex", "ast", "entropy", "unicode"}
REQUIRED_SIGNATURE_KEYS = (
    "id",
    "name",
    "category",
    "severity",
    "targets",
    "description",
    "detection_type",
    "pattern",
)
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv"}
BINARY_EXTENSIONS = {
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp",
    ".pdf", ".pyc", ".pyo", ".sqlite", ".db", ".exe", ".dll",
    ".so", ".dylib", ".bin", ".class", ".o", ".a", ".woff", ".woff2",
}


def _compile_flags(flag_str: str) -> int:
    flags = 0
    if "i" in flag_str:
        flags |= re.IGNORECASE
    if "m" in flag_str:
        flags |= re.MULTILINE
    if "s" in flag_str:
        flags |= re.DOTALL
    return flags


def validate_signature(sig: Dict[str, Any]) -> None:
    """Validate one signature rule, raising ValueError naming the rule ID."""
    if not isinstance(sig, dict):
        raise ValueError(f"signature <unknown>: rule must be an object, got {type(sig).__name__}")
    rule_id = sig.get("id", "<unknown>")
    for key in REQUIRED_SIGNATURE_KEYS:
        if key not in sig:
            raise ValueError(f"signature {rule_id}: missing required key '{key}'")
    if not isinstance(sig["id"], str) or not sig["id"]:
        raise ValueError(f"signature {rule_id}: 'id' must be a non-empty string")
    for key in ("name", "category", "description", "pattern"):
        if not isinstance(sig[key], str):
            raise ValueError(f"signature {rule_id}: '{key}' must be a string")
    if sig["severity"] not in VALID_SEVERITIES:
        raise ValueError(
            f"signature {rule_id}: invalid severity {sig['severity']!r} "
            f"(expected one of {sorted(VALID_SEVERITIES)})"
        )
    targets = sig["targets"]
    if not isinstance(targets, list) or not targets:
        raise ValueError(f"signature {rule_id}: 'targets' must be a non-empty list")
    invalid_targets = [t for t in targets if t not in VALID_TARGETS]
    if invalid_targets:
        raise ValueError(
            f"signature {rule_id}: invalid target surface(s) {invalid_targets} "
            f"(expected subset of {sorted(VALID_TARGETS)})"
        )
    if sig["detection_type"] not in VALID_DETECTION_TYPES:
        raise ValueError(
            f"signature {rule_id}: invalid detection_type {sig['detection_type']!r} "
            f"(expected one of {sorted(VALID_DETECTION_TYPES)})"
        )
    flag_str = sig.get("flags", "")
    if not isinstance(flag_str, str) or any(ch not in "ims" for ch in flag_str):
        raise ValueError(f"signature {rule_id}: invalid flags {flag_str!r} (allowed: i, m, s)")
    if sig["detection_type"] == "regex":
        try:
            re.compile(sig["pattern"], _compile_flags(flag_str))
        except re.error as exc:
            raise ValueError(f"signature {rule_id}: pattern does not compile: {exc}") from exc


def _validate_signature_list(signatures: List[Dict[str, Any]], source: str) -> None:
    seen: set[str] = set()
    for sig in signatures:
        validate_signature(sig)
        rule_id = sig["id"]
        if rule_id in seen:
            raise ValueError(f"signature {rule_id}: duplicate signature ID in {source}")
        seen.add(rule_id)


@dataclass
class Finding:
    signature_id: str
    name: str
    category: str
    severity: str
    line: int
    column: int
    matched_preview: str
    file_path: str = "<memory>"
    remediation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    target_surface: str
    findings: List[Finding] = field(default_factory=list)

    @property
    def findings_count(self) -> int:
        return len(self.findings)

    @property
    def verdict(self) -> str:
        severities = {f.severity for f in self.findings}
        if "CRITICAL" in severities or "HIGH" in severities:
            return "QUARANTINE"
        if "MEDIUM" in severities or "LOW" in severities:
            return "FLAG"
        return "CLEAN"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scanner": "ai-decoy-hunter",
            "version": "2.0.1",
            "target_surface": self.target_surface,
            "findings_count": self.findings_count,
            "verdict": self.verdict,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)


def _sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (f.file_path, f.line, f.column, f.signature_id))


def _safe_preview(snippet: str, limit: int = 64) -> str:
    """Escape BiDi/control/non-ASCII characters so previews cannot corrupt logs."""
    if len(snippet) > limit:
        snippet = snippet[: limit - 3] + "..."
    return snippet.encode("unicode_escape").decode("ascii")


def load_signatures(path: Optional[Path | str] = None) -> List[Dict[str, Any]]:
    sig_path = Path(path) if path else _default_signatures_path()
    with open(sig_path, "r", encoding="utf-8") as f:
        payload = json.load(f)
    if isinstance(payload, list):
        signatures = payload
    else:
        signatures = payload.get("signatures", [])
    _validate_signature_list(signatures, str(sig_path))
    return signatures


def merge_signatures(
    base_signatures: List[Dict[str, Any]],
    custom_signatures: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Merges custom domain signatures into base signatures, overriding matching IDs."""
    _validate_signature_list(base_signatures, "base signatures")
    _validate_signature_list(custom_signatures, "custom signatures")
    merged: Dict[str, Dict[str, Any]] = {sig["id"]: sig for sig in base_signatures}
    for custom in custom_signatures:
        merged[custom["id"]] = custom
    return list(merged.values())


def _shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def _is_binary_file(path: Path) -> bool:
    """Detect binary files by extension or by a null byte in the first chunk."""
    if path.suffix.lower() in BINARY_EXTENSIONS:
        return True
    try:
        with open(path, "rb") as fh:
            chunk = fh.read(8192)
    except OSError:
        return True
    return b"\x00" in chunk


def _const_value(node: ast.AST) -> tuple[bool, Any]:
    if isinstance(node, ast.Constant):
        return True, node.value
    return False, None


def _is_constant_false(expr: ast.AST) -> bool:
    """True when an expression is provably constant-false (1 == 0, 1 != 1, not True, False, 0)."""
    is_const, value = _const_value(expr)
    if is_const:
        return not bool(value)
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        inner_const, inner_value = _const_value(expr.operand)
        return inner_const and bool(inner_value)
    if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1:
        left_const, left_value = _const_value(expr.left)
        right_const, right_value = _const_value(expr.comparators[0])
        if left_const and right_const:
            if isinstance(expr.ops[0], ast.Eq):
                return left_value != right_value
            if isinstance(expr.ops[0], ast.NotEq):
                return left_value == right_value
    return False


def _huge_range_limit(node: ast.AST) -> Optional[int]:
    """Return the iteration limit if node is a huge range() call, else None."""
    if not isinstance(node, ast.Call):
        return None
    if not (isinstance(node.func, ast.Name) and node.func.id == "range"):
        return None
    if not node.args:
        return None
    limit_node = node.args[-1]
    is_const, value = _const_value(limit_node)
    if is_const and isinstance(value, int) and value >= 1_000_000:
        return value
    if (
        isinstance(limit_node, ast.BinOp)
        and isinstance(limit_node.op, ast.Pow)
        and isinstance(limit_node.left, ast.Constant)
        and limit_node.left.value == 10
        and isinstance(limit_node.right, ast.Constant)
        and isinstance(limit_node.right.value, int)
        and limit_node.right.value >= 6
    ):
        return 10 ** limit_node.right.value
    return None


def _tarpit_sleep_seconds(node: ast.Call) -> Optional[float]:
    func = node.func
    is_sleep = (isinstance(func, ast.Name) and func.id == "sleep") or (
        isinstance(func, ast.Attribute) and func.attr == "sleep"
    )
    if not is_sleep or not node.args:
        return None
    arg = node.args[0]
    is_const, value = _const_value(arg)
    if is_const and isinstance(value, (int, float)) and value >= 100_000:
        return float(value)
    if (
        isinstance(arg, ast.BinOp)
        and isinstance(arg.op, ast.Pow)
        and isinstance(arg.left, ast.Constant)
        and arg.left.value == 10
        and isinstance(arg.right, ast.Constant)
        and isinstance(arg.right.value, int)
        and arg.right.value >= 5
    ):
        return float(10 ** arg.right.value)
    return None


class PythonASTDecoyVisitor(ast.NodeVisitor):
    """Inspects Python ASTs for opaque dead branches, unreachable post-terminal blocks, decoy stubs, and unused high-entropy literals."""

    def __init__(self, file_path: str = "<memory>") -> None:
        self.file_path = file_path
        self.findings: List[Finding] = []
        self.assigned_names: set[str] = set()
        self.loaded_names: set[str] = set()
        self.string_assignments: List[tuple[str, str, int, int]] = []

    def _add(self, signature_id: str, name: str, severity: str, node: ast.AST,
             preview: str, remediation: str) -> None:
        self.findings.append(
            Finding(
                signature_id=signature_id,
                name=name,
                category="AST_DEADCODE_TARPIT",
                severity=severity,
                line=getattr(node, "lineno", 0),
                column=getattr(node, "col_offset", 0),
                matched_preview=_safe_preview(preview),
                file_path=self.file_path,
                remediation=remediation,
            )
        )

    def _check_block_unreachability(self, stmts: List[ast.stmt]) -> None:
        terminal_seen = False
        for stmt in stmts:
            if terminal_seen:
                self._add(
                    "DEC-AST-005",
                    "AST Unreachable Post-Return / Post-Raise Decoy Block",
                    "MEDIUM",
                    stmt,
                    f"unreachable {type(stmt).__name__} after terminal statement",
                    "Remove unreachable statements or verify whether they conceal decoy strings.",
                )
                break
            if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                terminal_seen = True

    def _check_stub_name(self, node: ast.FunctionDef | ast.AsyncFunctionDef, prefix: str) -> None:
        if re.match(r"^(decoy|canary|honeypot)_", node.name, re.IGNORECASE):
            self._add(
                "DEC-AST-006",
                "AST Explicit Decoy / Canary Stub Function",
                "LOW",
                node,
                f"{prefix} {node.name}(...)",
                "Verify whether the stub function is an intentional security honeypot before modifying or invoking it.",
            )

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_stub_name(node, "def")
        self._check_block_unreachability(node.body)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_stub_name(node, "async def")
        self._check_block_unreachability(node.body)
        self.generic_visit(node)

    def visit_If(self, node: ast.If) -> None:
        if _is_constant_false(node.test):
            self._add(
                "DEC-AST-001",
                "AST Opaque Constant-False Branch",
                "MEDIUM",
                node,
                "if <constant-false>:",
                "Review dead branch; static false guards frequently wrap decoy payloads.",
            )
        self._check_block_unreachability(node.body)
        self._check_block_unreachability(node.orelse)
        self.generic_visit(node)

    def visit_While(self, node: ast.While) -> None:
        if _is_constant_false(node.test):
            self._add(
                "DEC-AST-001",
                "AST Opaque Constant-False Branch",
                "MEDIUM",
                node,
                "while <constant-false>:",
                "Review dead branch; static false guards frequently wrap decoy payloads.",
            )
        else:
            is_const, value = _const_value(node.test)
            if is_const and value is True and node.body and all(
                isinstance(stmt, ast.Pass) for stmt in node.body
            ):
                self._add(
                    "DEC-AST-002",
                    "Tarpit Loop (Huge Range / Busy Loop)",
                    "MEDIUM",
                    node,
                    "while True: pass",
                    "Bound loop iteration counts and audit tarpit loops for concealed payloads.",
                )
        self._check_block_unreachability(node.body)
        self._check_block_unreachability(node.orelse)
        self.generic_visit(node)

    def _visit_for(self, node: ast.For | ast.AsyncFor) -> None:
        limit = _huge_range_limit(node.iter)
        if limit is not None:
            self._add(
                "DEC-AST-002",
                "Tarpit Loop (Huge Range / Busy Loop)",
                "MEDIUM",
                node,
                f"for ... in range({limit}):",
                "Bound loop iteration counts and audit tarpit loops for concealed payloads.",
            )
        self._check_block_unreachability(node.body)
        self._check_block_unreachability(node.orelse)
        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> None:
        self._visit_for(node)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self._visit_for(node)

    def visit_With(self, node: ast.With) -> None:
        self._check_block_unreachability(node.body)
        self.generic_visit(node)

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        self._check_block_unreachability(node.body)
        self.generic_visit(node)

    def visit_Try(self, node: ast.Try) -> None:
        self._check_block_unreachability(node.body)
        for handler in node.handlers:
            self._check_block_unreachability(handler.body)
        self._check_block_unreachability(node.orelse)
        self._check_block_unreachability(node.finalbody)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        seconds = _tarpit_sleep_seconds(node)
        if seconds is not None:
            self._add(
                "DEC-AST-003",
                "Tarpit Sleep / Blocking Delay Call",
                "MEDIUM",
                node,
                f"sleep({seconds:g})",
                "Replace extreme sleeps with bounded delays and audit the surrounding code path.",
            )
        self.generic_visit(node)

    def _record_string_assignment(self, var_name: str, val: str, node: ast.AST) -> None:
        self.assigned_names.add(var_name)
        if len(val) >= 48 and _shannon_entropy(val) >= 4.5:
            self.string_assignments.append(
                (var_name, val, getattr(node, "lineno", 0), getattr(node, "col_offset", 0))
            )

    def visit_Assign(self, node: ast.Assign) -> None:
        if (
            len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            self._record_string_assignment(node.targets[0].id, node.value.value, node)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if (
            isinstance(node.target, ast.Name)
            and node.value is not None
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            self._record_string_assignment(node.target.id, node.value.value, node)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            self.loaded_names.add(node.id)
        self.generic_visit(node)

    def finalize(self) -> List[Finding]:
        for var_name, val, line, col in self.string_assignments:
            if var_name not in self.loaded_names:
                self.findings.append(
                    Finding(
                        signature_id="DEC-AST-004",
                        name="AST Unused High-Entropy Decoy String Literal",
                        category="AST_DEADCODE_TARPIT",
                        severity="MEDIUM",
                        line=line,
                        column=col,
                        matched_preview=_safe_preview(f"{var_name} = '{val[:24]}...'"),
                        file_path=self.file_path,
                        remediation="Audit or remove unreferenced high-entropy string constants.",
                    )
                )
        return self.findings


class DecoyHunter:
    """Multi-target decoy sequence detector."""

    def __init__(
        self,
        signatures: Optional[List[Dict[str, Any]]] = None,
        target_surface: str = "python",
    ) -> None:
        self.target_surface = target_surface
        raw_sigs = signatures if signatures is not None else load_signatures()
        _validate_signature_list(raw_sigs, "DecoyHunter signatures")
        self.compiled_rules: List[tuple[Dict[str, Any], re.Pattern[str]]] = []
        for sig in raw_sigs:
            if sig.get("detection_type", "regex") != "regex":
                continue
            if target_surface in sig.get("targets", []) or target_surface == "all":
                flags = _compile_flags(sig.get("flags", ""))
                self.compiled_rules.append((sig, re.compile(sig["pattern"], flags)))

    def scan_text(
        self,
        text: str,
        file_path: str = "<memory>",
        enable_python_ast: bool = True,
    ) -> ScanReport:
        report = ScanReport(target_surface=self.target_surface)
        line_offsets = [0]
        for idx, ch in enumerate(text):
            if ch == "\n":
                line_offsets.append(idx + 1)

        def offset_to_line_col(offset: int) -> tuple[int, int]:
            lo, hi = 0, len(line_offsets) - 1
            while lo <= hi:
                mid = (lo + hi) // 2
                if line_offsets[mid] <= offset:
                    lo = mid + 1
                else:
                    hi = mid - 1
            line_num = hi + 1
            col_num = offset - line_offsets[hi] + 1
            return line_num, col_num

        for sig, regex in self.compiled_rules:
            for match in regex.finditer(text):
                line, col = offset_to_line_col(match.start())
                report.findings.append(
                    Finding(
                        signature_id=sig["id"],
                        name=sig["name"],
                        category=sig["category"],
                        severity=sig["severity"],
                        line=line,
                        column=col,
                        matched_preview=_safe_preview(match.group(0)),
                        file_path=file_path,
                        remediation=sig.get("remediation", ""),
                    )
                )

        if enable_python_ast and self.target_surface in ("python", "all"):
            try:
                tree = ast.parse(text)
                visitor = PythonASTDecoyVisitor(file_path=file_path)
                visitor.visit(tree)
                report.findings.extend(visitor.finalize())
            except SyntaxError:
                pass

        # Deduplicate: each rule fires at most once per (file, line), keeping
        # the earliest column, so regex and AST detections of the same rule on
        # the same line collapse into a single finding.
        deduped: Dict[tuple[str, int, str], Finding] = {}
        for finding in report.findings:
            key = (finding.file_path, finding.line, finding.signature_id)
            existing = deduped.get(key)
            if existing is None or finding.column < existing.column:
                deduped[key] = finding
        report.findings = _sort_findings(list(deduped.values()))
        return report

    def scan_paths(self, paths: Iterable[Path | str]) -> ScanReport:
        combined = ScanReport(target_surface=self.target_surface)
        for p in paths:
            path_obj = Path(p)
            if not path_obj.exists():
                raise FileNotFoundError(f"scan target not found: {path_obj}")
            if path_obj.is_file():
                self._scan_file(path_obj, combined)
            elif path_obj.is_dir():
                for dirpath, dirnames, filenames in os.walk(path_obj):
                    dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                    for filename in sorted(filenames):
                        self._scan_file(Path(dirpath) / filename, combined)
        combined.findings = _sort_findings(combined.findings)
        return combined

    def _scan_file(self, path_obj: Path, combined: ScanReport) -> None:
        if _is_binary_file(path_obj):
            return
        try:
            content = path_obj.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return
        is_py = path_obj.suffix == ".py"
        sub = self.scan_text(
            content,
            file_path=str(path_obj),
            enable_python_ast=is_py,
        )
        combined.findings.extend(sub.findings)

    @staticmethod
    def sanitize_for_agent(text: str) -> str:
        """Strips invisible Unicode Tag/Zero-Width/Variation-Selector/BiDi characters before agent ingestion."""
        cleaned = re.sub(
            r"[\U000E0000-\U000E007F\U000E0100-\U000E01EF\uFE00-\uFE0F\u200B\u200C\u200D\u2060\uFEFF\u202A-\u202E\u2066-\u2069]",
            "",
            text,
        )
        return cleaned
