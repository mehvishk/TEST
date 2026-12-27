import argparse
import io
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import markdown
from xhtml2pdf import pisa

from static_analyzer import HybridStaticAnalyzer


def convert_md_to_pdf(md_content: str, pdf_path: Path) -> None:
    html_body = markdown.markdown(md_content, extensions=["tables", "fenced_code"])
    html_doc = f"""
    <html>
    <head>
        <style>
            body {{ font-family: Arial, sans-serif; font-size: 11pt; color: #222; padding: 20px; line-height: 1.5; }}
            h1 {{ color: #0f172a; border-bottom: 2px solid #2563eb; padding-bottom: 6px; }}
            h2 {{ color: #1e293b; margin-top: 20px; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; }}
            code {{ background: #f1f5f9; padding: 2px 4px; border-radius: 3px; font-size: 9pt; }}
            pre {{ background: #f1f5f9; padding: 10px; border-radius: 6px; font-size: 9pt; white-space: pre-wrap; }}
            table {{ width: 100%; border-collapse: collapse; margin-top: 10px; }}
            th, td {{ border: 1px solid #cbd5e1; padding: 8px; text-align: left; font-size: 9.5pt; }}
            th {{ background: #e2e8f0; }}
        </style>
    </head>
    <body>
        <h1>DevAgent CI Push Audit Report</h1>
        {html_body}
    </body>
    </html>
    """
    buf = io.BytesIO()
    status = pisa.CreatePDF(io.StringIO(html_doc), dest=buf)
    if status.err:
        raise RuntimeError("Failed to render PDF report.")
    pdf_path.write_bytes(buf.getvalue())


def get_changed_py_files() -> list[str]:
    try:
        out = subprocess.check_output(
            ["git", "diff", "--name-only", "HEAD~1", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        files = [
            line.strip()
            for line in out.splitlines()
            if line.strip().endswith(".py") and Path(line.strip()).exists()
        ]
        if files:
            return files
    except Exception:
        pass

    # Fallback on first push (no HEAD~1): scan top-level/repo .py files excluding venv
    fallback = []
    for p in Path(".").rglob("*.py"):
        parts = {part.lower() for part in p.parts}
        if parts & {"venv", ".venv", "__pycache__", ".git"}:
            continue
        fallback.append(str(p))
    return sorted(fallback)[:25]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", default="audit_artifacts")
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    analyzer = HybridStaticAnalyzer()
    files = get_changed_py_files()
    repo = os.getenv("GITHUB_REPOSITORY", "local/devagent")
    sha = os.getenv("GITHUB_SHA", "local")[:7]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    md_lines = [
        f"- **Repository:** `{repo}`",
        f"- **Commit:** `{sha}`",
        f"- **Generated:** {now}",
        f"- **Python Files Audited:** {len(files)}",
        "",
        "## Findings",
        "",
        "| File | Line | Tool | Severity | Issue |",
        "| --- | --- | --- | --- | --- |",
    ]

    total_findings = 0
    for f in files:
        code = Path(f).read_text(encoding="utf-8", errors="replace")
        res = analyzer.analyze(code, filename=f)
        if not res.findings:
            md_lines.append(f"| `{f}` | - | AST/Bandit | CLEAN | No issues detected |")
            continue
        for item in res.findings:
            total_findings += 1
            msg = str(item.issue_text).replace("|", "/").replace("\n", " ")
            md_lines.append(
                f"| `{f}` | {item.line_number} | {item.tool} | {item.severity} | {msg} |"
            )

    md_lines.insert(5, f"- **Total Findings:** {total_findings}")
    md_content = "\n".join(md_lines)

    md_path = out_dir / "devagent_report.md"
    pdf_path = out_dir / "devagent_report.pdf"
    md_path.write_text(md_content, encoding="utf-8")
    convert_md_to_pdf(md_content, pdf_path)
    print(f"Generated: {md_path} and {pdf_path} (findings={total_findings})")


if __name__ == "__main__":
    main()