import ast
import json
import logging
import os
import subprocess
import tempfile
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Any, Optional

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("DevAgent.StaticAnalyzer")


@dataclass
class StaticFinding:
    tool: str                  # "AST" or "Bandit"
    rule_id: str               # e.g., "B608", "AST-001", "SYNTAX-ERR"
    issue_text: str
    severity: str              # LOW, MEDIUM, HIGH, CRITICAL
    confidence: str            # LOW, MEDIUM, HIGH
    line_number: int
    code_snippet: str = ""
    cwe_id: Optional[str] = None


@dataclass
class HybridAnalysisResult:
    language: str
    is_valid_syntax: bool
    syntax_error: Optional[str] = None
    ast_metrics: Dict[str, Any] = field(default_factory=dict)
    findings: List[StaticFinding] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_prompt_context(self) -> str:
        """Formats AST + Bandit results as structured context for CrewAI agents."""
        if not self.findings and self.is_valid_syntax and not self.warnings:
            return (
                "### DETERMINISTIC STATIC ANALYSIS (AST + BANDIT)\n"
                "- **Syntax Status:** Valid Python AST\n"
                "- **Static Findings:** 0 deterministic rule violations detected.\n"
                "- **Agent Focus:** Perform deep semantic logic, business flaw, and taint flow inspection."
            )

        lines = ["### DETERMINISTIC STATIC ANALYSIS (AST + BANDIT)"]
        lines.append(f"- **Language:** {self.language}")
        lines.append(f"- **Syntax Valid:** {self.is_valid_syntax}")

        if self.syntax_error:
            lines.append(f"- **Syntax Error:** `{self.syntax_error}`")

        if self.ast_metrics:
            lines.append(
                f"- **AST Metrics:** {self.ast_metrics.get('functions_count', 0)} functions, "
                f"{self.ast_metrics.get('classes_count', 0)} classes, "
                f"Imports: `{', '.join(self.ast_metrics.get('imports', [])) or 'None'}`"
            )

        for w in self.warnings:
            lines.append(f"- **Warning:** {w}")

        if self.findings:
            lines.append("\n#### Verified Static Findings (Incorporate & Explain):")
            for idx, f in enumerate(self.findings, 1):
                cwe_str = f" | CWE-{f.cwe_id}" if f.cwe_id else ""
                lines.append(
                    f"{idx}. **[{f.tool} | {f.rule_id}{cwe_str}]** (Line {f.line_number} | "
                    f"Severity: {f.severity} | Confidence: {f.confidence}): {f.issue_text}"
                )
        return "\n".join(lines)


class HybridStaticAnalyzer:
    """Combines Python's built-in `ast` module with the `bandit` security linter."""

    DANGEROUS_CALLS = {
        "eval": ("AST-001", "Use of eval() allows arbitrary code execution.", "HIGH"),
        "exec": ("AST-002", "Use of exec() allows arbitrary code execution.", "HIGH"),
        "pickle.loads": ("AST-003", "Deserializing untrusted data with pickle.loads() is unsafe.", "HIGH"),
        "os.system": ("AST-004", "os.system() is vulnerable to shell injection; use subprocess.run(..., shell=False).", "HIGH"),
    }

    def analyze(self, source_code: str, filename: str = "submitted_code.py") -> HybridAnalysisResult:
        if not source_code or not source_code.strip():
            logger.warning("Empty source code provided.")
            return HybridAnalysisResult(
                language="unknown",
                is_valid_syntax=False,
                warnings=["Empty source file provided. AST and Bandit checks skipped."]
            )

        ext = os.path.splitext(filename)[1].lower()
        if ext and ext != ".py":
            logger.info(f"Non-Python file '{ext}' detected. Skipping Python AST & Bandit.")
            return HybridAnalysisResult(
                language=ext.lstrip("."),
                is_valid_syntax=True,
                warnings=[f"Extension '{ext}' is not Python. Bandit & Python AST skipped; delegating to LLM agents."]
            )

        result = HybridAnalysisResult(language="python", is_valid_syntax=True)
        ast_findings = self._run_ast_analysis(source_code, result)

        bandit_findings = []
        if result.is_valid_syntax:
            bandit_findings = self._run_bandit_analysis(source_code, result)
        else:
            result.warnings.append("Bandit skipped due to Python SyntaxError.")

        result.findings = self._deduplicate_findings(bandit_findings, ast_findings)
        return result

    def _run_ast_analysis(self, source_code: str, result: HybridAnalysisResult) -> List[StaticFinding]:
        findings: List[StaticFinding] = []
        source_lines = source_code.splitlines()

        try:
            tree = ast.parse(source_code)
        except SyntaxError as e:
            logger.error(f"AST SyntaxError at line {e.lineno}: {e.msg}")
            result.is_valid_syntax = False
            result.syntax_error = f"Line {e.lineno}: {e.msg}"
            findings.append(StaticFinding(
                tool="AST",
                rule_id="SYNTAX-ERR",
                issue_text=f"Python SyntaxError: {e.msg}",
                severity="CRITICAL",
                confidence="HIGH",
                line_number=e.lineno or 1,
                code_snippet=source_lines[e.lineno - 1].strip() if e.lineno and e.lineno <= len(source_lines) else ""
            ))
            return findings
        except Exception as e:
            logger.exception("AST parsing failed unexpectedly.")
            result.is_valid_syntax = False
            result.syntax_error = str(e)
            return findings

        imports, functions, classes = [], [], []

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.append(node.module)
            elif isinstance(node, ast.FunctionDef):
                functions.append(node.name)
            elif isinstance(node, ast.ClassDef):
                classes.append(node.name)
            elif isinstance(node, ast.ExceptHandler) and node.type is None:
                findings.append(StaticFinding(
                    tool="AST",
                    rule_id="AST-BARE-EXCEPT",
                    issue_text="Bare 'except:' clause catches SystemExit/KeyboardInterrupt; catch specific exceptions.",
                    severity="LOW",
                    confidence="HIGH",
                    line_number=node.lineno,
                    code_snippet=source_lines[node.lineno - 1].strip() if node.lineno <= len(source_lines) else ""
                ))
            elif isinstance(node, ast.Call):
                call_name = self._resolve_call_name(node.func)
                if call_name in self.DANGEROUS_CALLS:
                    rule_id, msg, sev = self.DANGEROUS_CALLS[call_name]
                    findings.append(StaticFinding(
                        tool="AST",
                        rule_id=rule_id,
                        issue_text=msg,
                        severity=sev,
                        confidence="HIGH",
                        line_number=node.lineno,
                        code_snippet=source_lines[node.lineno - 1].strip() if node.lineno <= len(source_lines) else ""
                    ))

        result.ast_metrics = {
            "imports": sorted(list(set(imports))),
            "functions": functions,
            "functions_count": len(functions),
            "classes": classes,
            "classes_count": len(classes),
            "total_lines": len(source_lines)
        }
        return findings

    def _resolve_call_name(self, func_node: ast.AST) -> str:
        if isinstance(func_node, ast.Name):
            return func_node.id
        elif isinstance(func_node, ast.Attribute):
            parent = self._resolve_call_name(func_node.value)
            return f"{parent}.{func_node.attr}" if parent else func_node.attr
        return ""

    def _run_bandit_analysis(self, source_code: str, result: HybridAnalysisResult) -> List[StaticFinding]:
        findings: List[StaticFinding] = []
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False, encoding="utf-8") as tmp_file:
                tmp_file.write(source_code)
                tmp_path = tmp_file.name

            proc = subprocess.run(["bandit", "-f", "json", "-q", tmp_path], capture_output=True, text=True, timeout=15)
            if proc.returncode not in (0, 1):
                result.warnings.append(f"Bandit warning: {proc.stderr.strip() or 'Execution error'}")
                return findings

            if proc.stdout.strip():
                bandit_data = json.loads(proc.stdout)
                for item in bandit_data.get("results", []):
                    cwe_info = item.get("issue_cwe", {})
                    cwe_id = str(cwe_info.get("id")) if isinstance(cwe_info, dict) and cwe_info.get("id") else None
                    findings.append(StaticFinding(
                        tool="Bandit",
                        rule_id=item.get("test_id", "B000"),
                        issue_text=item.get("issue_text", "Security issue detected"),
                        severity=item.get("issue_severity", "MEDIUM").upper(),
                        confidence=item.get("issue_confidence", "MEDIUM").upper(),
                        line_number=item.get("line_number", 0),
                        code_snippet=item.get("code", "").strip(),
                        cwe_id=cwe_id
                    ))
        except FileNotFoundError:
            result.warnings.append("Bandit CLI not found; install via `pip install bandit`.")
        except Exception as e:
            result.warnings.append(f"Bandit execution error: {str(e)}")
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
        return findings

    def _deduplicate_findings(
        self,
        bandit_findings: List[StaticFinding],
        ast_findings: List[StaticFinding]
    ) -> List[StaticFinding]:
        merged: List[StaticFinding] = list(bandit_findings)
        overlap_map = {
            "AST-001": {"B307"},          # eval
            "AST-002": {"B102"},          # exec
            "AST-003": {"B301"},          # pickle
            "AST-004": {"B605", "B607"},  # os.system
        }
        bandit_line_rules = {(f.line_number, f.rule_id) for f in bandit_findings}

        for af in ast_findings:
            eq_ids = overlap_map.get(af.rule_id, set())
            if not any((af.line_number, b_id) in bandit_line_rules for b_id in eq_ids):
                merged.append(af)

        merged.sort(key=lambda x: x.line_number)
        return merged