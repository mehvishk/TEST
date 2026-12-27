from datetime import datetime, timezone
import re
from typing import Any, Callable, Dict, List, Optional
from static_analyzer import HybridStaticAnalyzer


def _extract_patch_block(report_md: str, fallback_code: str) -> str:
    matches = re.findall(r"```python(.*?)```", report_md, re.DOTALL)
    return matches[-1].strip() if matches else fallback_code


def run_repository_audit(
    repo_meta: Dict[str, Any],
    branch: str,
    selected_files: List[Dict[str, Any]],
    manifests: List[str],
    skipped_count: int,
    fetch_content_fn: Callable[[str], str],
    llm_audit_fn: Optional[Callable[[str, str], Dict[str, Any]]] = None,
    use_bandit: bool = True,
    max_llm_files: int = 3,
    progress_cb: Optional[Callable[[int, int, str], None]] = None,
) -> Dict[str, Any]:
    analyzer = HybridStaticAnalyzer()
    findings: List[Dict[str, Any]] = []
    patches: List[Dict[str, Any]] = []
    file_sources: Dict[str, str] = {}
    languages = sorted({f["language"] for f in selected_files})
    analyzed_count = 0
    llm_used = 0

    total = len(selected_files)
    for idx, fmeta in enumerate(selected_files, start=1):
        path = fmeta["path"]
        lang = fmeta["language"]
        if progress_cb:
            progress_cb(idx, total, f"Scanning {path}...")

        try:
            code = fetch_content_fn(path)
        except Exception as exc:
            skipped_count += 1
            findings.append({
                "id": f"FETCH-{idx}",
                "title": "Repository File Fetch Failure",
                "category": "IO / Access",
                "severity": "MEDIUM",
                "confidence": "HIGH",
                "file": path,
                "language": lang,
                "line": 1,
                "snippet": "",
                "explanation": str(exc),
                "why_problematic": "Incomplete repository coverage can hide vulnerabilities.",
                "recommendation": "Verify token permissions and file size limits.",
                "patched_code": "",
                "patch_status": "rejected",
            })
            continue

        file_sources[path] = code
        analyzed_count += 1

        if lang == "python":
            res = analyzer.analyze(code, filename=path)
            if not use_bandit:
                res.findings = [f for f in res.findings if f.tool != "Bandit"]

            for f_idx, item in enumerate(res.findings, start=1):
                fid = f"{path}:{item.line_number}:{item.rule_id}:{f_idx}"
                findings.append({
                    "id": fid,
                    "title": f"{item.rule_id} ({item.tool})",
                    "category": "Security" if item.tool == "Bandit" or item.rule_id.startswith("AST-00") else "Code Quality / Syntax",
                    "severity": item.severity,
                    "confidence": item.confidence,
                    "file": path,
                    "language": "python",
                    "line": item.line_number,
                    "snippet": item.code_snippet,
                    "explanation": item.issue_text,
                    "why_problematic": f"CWE-{item.cwe_id}" if item.cwe_id else "Deterministic static rule violation.",
                    "recommendation": "Apply parameterized APIs, explicit exception handling, or secrets management.",
                    "patched_code": "",
                    "patch_status": "pending",
                })

            # Run LLM patch generation only on a bounded subset of flagged Python files to protect TPM limits
            if llm_audit_fn and res.findings and llm_used < max_llm_files:
                llm_used += 1
                try:
                    llm_out = llm_audit_fn(code, path)
                    report_md = llm_out.get("report_md", "")
                    patched = _extract_patch_block(report_md, code)
                    if patched and patched != code:
                        patches.append({
                            "file": path,
                            "finding_ids": [x["id"] for x in findings if x["file"] == path],
                            "original_code": code,
                            "patched_code": patched,
                            "status": "pending",
                            "report_excerpt": report_md[:1200],
                        })
                except Exception:
                    pass
        else:
            # Non-Python files: preserve language & avoid Bandit; record lightweight hygiene check
            for line_no, line in enumerate(code.splitlines(), start=1):
                if re.search(r"\b(eval|dangerouslySetInnerHTML|innerHTML)\b", line):
                    findings.append({
                        "id": f"{path}:{line_no}:GEN-001",
                        "title": "Potentially Unsafe Dynamic Sink",
                        "category": "Security",
                        "severity": "MEDIUM",
                        "confidence": "LOW",
                        "file": path,
                        "language": lang,
                        "line": line_no,
                        "snippet": line.strip(),
                        "explanation": "Dynamic evaluation or DOM injection sink detected.",
                        "why_problematic": "Untrusted inputs reaching this sink can cause XSS or RCE.",
                        "recommendation": "Sanitize input or use safe framework APIs.",
                        "patched_code": "",
                        "patch_status": "pending",
                    })

    summary = {
        "total_issues": len(findings),
        "critical": sum(1 for x in findings if x["severity"] == "CRITICAL"),
        "high": sum(1 for x in findings if x["severity"] == "HIGH"),
        "medium": sum(1 for x in findings if x["severity"] == "MEDIUM"),
        "low": sum(1 for x in findings if x["severity"] == "LOW"),
        "security_vulnerabilities": sum(1 for x in findings if x["category"] == "Security"),
        "syntax_errors": sum(1 for x in findings if "SYNTAX" in x["title"]),
        "code_quality_issues": sum(1 for x in findings if "Quality" in x["category"] or "Syntax" in x["category"]),
        "performance_issues": 0,
    }

    return {
        "repository": {
            "name": repo_meta.get("name", ""),
            "full_name": repo_meta.get("full_name", ""),
            "owner": repo_meta.get("owner", {}).get("login", ""),
            "branch": branch,
            "private": bool(repo_meta.get("private", False)),
            "languages": languages,
            "manifests": manifests,
            "files_analyzed": analyzed_count,
            "files_skipped": skipped_count,
            "scanned_at": datetime.now(timezone.utc).isoformat(),
        },
        "summary": summary,
        "findings": findings,
        "patches": patches,
        "file_sources": file_sources,
    }