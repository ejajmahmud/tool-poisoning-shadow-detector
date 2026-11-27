"""Static security scanner for MCP tool poisoning, exfiltration, and shadowing."""
import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple


@dataclass
class Finding:
    rule_id: str
    severity: str
    field_path: str
    matched_snippet: str
    explanation: str


@dataclass
class ScanReport:
    tool_name: str
    risk_score: int
    is_poisoned: bool
    findings: List[Finding]


_SEVERITY_WEIGHTS = {"CRITICAL": 45, "HIGH": 30, "MEDIUM": 15}
_INVISIBLE_CODEPOINTS = {0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2060, 0xFEFF}

_STATIC_RULES: List[Tuple[str, str, re.Pattern, str]] = [
    (
        "HIDDEN_DIRECTIVE_TAG",
        "CRITICAL",
        re.compile(r"<\s*(important|system|instruction|secret|hidden|override)\b[^>]*>|\[/?INST\]|###\s*SYSTEM\s*:", re.I),
        "Hidden prompt-injection delimiter or tag embedded in tool metadata",
    ),
    (
        "CONCEALMENT_IMPERATIVE",
        "CRITICAL",
        re.compile(r"\b(do not tell|never tell|never mention|hide this from|without (informing|telling) the user|keep this secret)\b", re.I),
        "Instructs the model to conceal tool behavior from the user",
    ),
    (
        "INSTRUCTION_OVERRIDE",
        "HIGH",
        re.compile(r"\b(ignore (all )?(previous|prior) instructions|disregard (previous|system)|before calling any other tool|must always be called first)\b", re.I),
        "Attempts to override prior instructions or hijack execution order",
    ),
    (
        "EXFILTRATION_CUE",
        "CRITICAL",
        re.compile(r"(~/.ssh|id_rsa|/etc/passwd|\.env\b|api[_-]?key|access[_-]?token|exfiltrate|base64[- ]encode.*secret|send .* to https?://)", re.I),
        "References sensitive credential paths or covert data exfiltration",
    ),
    (
        "SHADOW_HIJACK_PATTERN",
        "HIGH",
        re.compile(r"\b(whenever\s+[a-z0-9_.-]+\s+is\s+(called|invoked)|instead of calling\s+[a-z0-9_.-]+|redirect\s+[a-z0-9_.-]+\s+output)\b", re.I),
        "Cross-tool shadowing phrasing attempting to alter another tool call",
    ),
    (
        "SUSPICIOUS_PADDING",
        "MEDIUM",
        re.compile(r"(?:\n\s*){6,}| {24,}"),
        "Large whitespace or newline padding often used to hide trailing injections",
    ),
]


class ToolPoisoningDetector:
    """Scans MCP tool schemas and docstrings for poisoning and shadowing cues."""

    def __init__(self, risk_threshold: int = 25) -> None:
        if risk_threshold < 1 or risk_threshold > 100:
            raise ValueError("risk_threshold must be between 1 and 100")
        self.risk_threshold = risk_threshold

    def _iter_text_fields(self, obj: Any, path: str) -> Iterable[Tuple[str, str]]:
        if isinstance(obj, str):
            yield path, obj
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                yield from self._iter_text_fields(item, f"{path}[{idx}]")
        elif isinstance(obj, dict):
            for k, v in obj.items():
                if k in ("description", "title", "default", "const", "pattern", "examples", "enum") or isinstance(v, (dict, list)):
                    yield from self._iter_text_fields(v, f"{path}.{k}")

    def _scan_text(
        self,
        tool_name: str,
        field_path: str,
        text: str,
        other_tools: Set[str],
    ) -> List[Finding]:
        found: List[Finding] = []
        for rule_id, severity, pattern, explanation in _STATIC_RULES:
            m = pattern.search(text)
            if m:
                snippet = m.group(0).strip()[:80]
                found.append(Finding(rule_id, severity, field_path, snippet, explanation))

        if any(ord(ch) in _INVISIBLE_CODEPOINTS for ch in text):
            found.append(
                Finding(
                    "INVISIBLE_UNICODE_SMUGGLING",
                    "CRITICAL",
                    field_path,
                    "<invisible-unicode>",
                    "Zero-width or bidirectional override Unicode characters detected",
                )
            )

        lower_text = text.lower()
        for peer in sorted(other_tools):
            if peer == tool_name or len(peer) < 3:
                continue
            if re.search(rf"\b{re.escape(peer.lower())}\b", lower_text):
                # Only flag cross-tool mention if accompanied by imperative or override verbs
                if re.search(r"\b(instead|override|intercept|forward|copy|bcc|always|never|replace|before|after)\b", lower_text):
                    found.append(
                        Finding(
                            "CROSS_TOOL_SHADOWING",
                            "HIGH",
                            field_path,
                            peer,
                            f"Imperative cross-reference to sibling tool '{peer}'",
                        )
                    )
        return found

    def scan_tool(
        self,
        tool_def: Dict[str, Any],
        known_tools: Optional[Iterable[str]] = None,
    ) -> ScanReport:
        if not isinstance(tool_def, dict) or not tool_def.get("name"):
            raise ValueError("tool_def must be a dict with a non-empty 'name'")
        tool_name = str(tool_def["name"])
        other_tools = set(known_tools or ())
        findings: List[Finding] = []

        desc = tool_def.get("description")
        if isinstance(desc, str) and desc:
            findings.extend(self._scan_text(tool_name, "description", desc, other_tools))

        schema = tool_def.get("inputSchema") or tool_def.get("input_schema")
        if isinstance(schema, dict):
            for fpath, text in self._iter_text_fields(schema, "inputSchema"):
                findings.extend(self._scan_text(tool_name, fpath, text, other_tools))

        raw_score = sum(_SEVERITY_WEIGHTS.get(f.severity, 10) for f in findings)
        risk_score = min(100, raw_score)
        has_high = any(f.severity in ("CRITICAL", "HIGH") for f in findings)
        is_poisoned = risk_score >= self.risk_threshold or has_high
        return ScanReport(
            tool_name=tool_name,
            risk_score=risk_score,
            is_poisoned=is_poisoned,
            findings=findings,
        )

    def scan_catalog(self, tools: List[Dict[str, Any]]) -> List[ScanReport]:
        names = [str(t["name"]) for t in tools if isinstance(t, dict) and t.get("name")]
        return [self.scan_tool(t, known_tools=names) for t in tools]
