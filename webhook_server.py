import json
import os
from datetime import datetime, timezone
from pathlib import Path
from fastapi import FastAPI, Header, HTTPException, Request

from agents import run_devagent_hybrid_audit
from github_repo_engine import EXCLUDED_DIRS, GitHubRepoClient
from repo_audit_orchestrator import run_repository_audit

app = FastAPI(title="DevAgent GitHub Webhook")
client = GitHubRepoClient()
HISTORY_FILE = Path("scan_history.json")


def _append_history(entry: dict) -> None:
    history = []
    if HISTORY_FILE.exists():
        try:
            history = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
        except Exception:
            history = []
    history.insert(0, entry)
    HISTORY_FILE.write_text(json.dumps(history[:50], indent=2), encoding="utf-8")


@app.post("/webhooks/github")
async def github_webhook(
    request: Request,
    x_github_event: str = Header(default=""),
    x_hub_signature_256: str = Header(default=""),
):
    raw_body = await request.body()
    secret = os.getenv("GITHUB_WEBHOOK_SECRET", "").strip()
    if not client.verify_webhook_signature(raw_body, x_hub_signature_256, secret):
        raise HTTPException(status_code=401, detail="Invalid webhook signature")

    if x_github_event != "push":
        return {"ok": True, "ignored_event": x_github_event}

    payload = json.loads(raw_body.decode("utf-8"))
    repo_meta = payload.get("repository", {})
    full_name = repo_meta.get("full_name", "")
    if "/" not in full_name:
        raise HTTPException(status_code=400, detail="Missing repository full_name")

    owner, repo = full_name.split("/", 1)
    branch = payload.get("ref", "refs/heads/main").replace("refs/heads/", "", 1)
    token = os.getenv("GITHUB_BOT_TOKEN", "").strip()
    if not token:
        raise HTTPException(status_code=500, detail="GITHUB_BOT_TOKEN not set")

    changed_paths = []
    for commit in payload.get("commits", []):
        for p in commit.get("added", []) + commit.get("modified", []):
            lower = p.lower()
            if not any(d in lower for d in EXCLUDED_DIRS) and p not in changed_paths:
                changed_paths.append(p)

    selected_files = [{"path": p, "language": "python" if p.endswith(".py") else "other"} for p in changed_paths[:20]]
    use_llm = os.getenv("WEBHOOK_USE_LLM", "false").lower() == "true"

    report = run_repository_audit(
        repo_meta=repo_meta,
        branch=branch,
        selected_files=selected_files,
        manifests=[],
        skipped_count=0,
        fetch_content_fn=lambda path: client.fetch_file(owner, repo, path, branch, token),
        llm_audit_fn=(lambda c, p: run_devagent_hybrid_audit(c, filename=p)) if use_llm else None,
        use_bandit=True,
        max_llm_files=2,
    )

    summary_entry = {
        "repo": full_name,
        "branch": branch,
        "head_commit": payload.get("after", "")[:7],
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "files_analyzed": report["repository"]["files_analyzed"],
        "total_issues": report["summary"]["total_issues"],
        "high_or_critical": report["summary"]["high"] + report["summary"]["critical"],
        "source": "webhook_push",
    }
    _append_history(summary_entry)
    return {"ok": True, "scan": summary_entry}