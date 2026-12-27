import base64
import hashlib
import hmac
import os
import re
import secrets
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode
import requests

GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"
GITHUB_API_BASE = "https://api.github.com"

EXCLUDED_DIRS = {
    "node_modules/", ".git/", ".venv/", "venv/", "__pycache__/",
    "dist/", "build/", ".next/", ".tox/", "target/", "vendor/",
}
CODE_EXT_LANG = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".java": "java",
    ".go": "go", ".rs": "rust", ".c": "c", ".cpp": "cpp", ".cs": "csharp",
}
MANIFEST_FILES = {
    "requirements.txt", "pyproject.toml", "setup.py", "poetry.lock",
    "package.json", "package-lock.json", "go.mod", "cargo.toml", "pom.xml",
}
MAX_FILE_BYTES = 200_000
MAX_FILES_PER_SCAN = 40


class GitHubRepoError(Exception):
    pass


def redact_secrets(text: str, token: Optional[str] = None) -> str:
    out = text.replace(token, "[REDACTED]") if token else text
    return re.sub(r"(ghp_|gho_|ghu_|ghs_|github_pat_)[A-Za-z0-9_]+", "[REDACTED]", out)


class GitHubRepoClient:
    def __init__(self) -> None:
        self.client_id = os.getenv("GITHUB_CLIENT_ID", "").strip()
        self.client_secret = os.getenv("GITHUB_CLIENT_SECRET", "").strip()
        self.redirect_uri = os.getenv("GITHUB_REDIRECT_URI", "http://localhost:8501").strip()

    def oauth_ready(self) -> bool:
        return bool(self.client_id and self.client_secret)

    @staticmethod
    def new_state() -> str:
        return secrets.token_urlsafe(24)

    def authorize_url(self, state: str, private_repos: bool = True) -> str:
        scope = "repo read:user" if private_repos else "public_repo read:user"
        return f"{GITHUB_AUTHORIZE_URL}?{urlencode({'client_id': self.client_id, 'redirect_uri': self.redirect_uri, 'scope': scope, 'state': state})}"

    def exchange_code(self, code: str, expected_state: str, returned_state: str) -> str:
        if not expected_state or returned_state != expected_state:
            raise GitHubRepoError("OAuth state mismatch. Please reconnect.")
        resp = requests.post(
            GITHUB_TOKEN_URL,
            headers={"Accept": "application/json"},
            data={
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "code": code,
                "redirect_uri": self.redirect_uri,
            },
            timeout=15,
        )
        data = resp.json() if resp.content else {}
        if resp.status_code != 200 or "access_token" not in data:
            raise GitHubRepoError(data.get("error_description") or "GitHub OAuth token exchange failed.")
        return data["access_token"]

    def _get(self, path: str, token: str, params: Optional[Dict[str, Any]] = None) -> Tuple[Any, Dict[str, str]]:
        resp = requests.get(
            f"{GITHUB_API_BASE}{path}",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            params=params,
            timeout=20,
        )
        rate = {
            "remaining": resp.headers.get("X-RateLimit-Remaining", "?"),
            "limit": resp.headers.get("X-RateLimit-Limit", "?"),
            "reset": resp.headers.get("X-RateLimit-Reset", ""),
        }
        if resp.status_code == 401:
            raise GitHubRepoError("Invalid or expired GitHub token.")
        if resp.status_code == 403:
            msg = "GitHub API rate limit reached." if rate["remaining"] == "0" else "Repository access forbidden (check private repo permissions)."
            raise GitHubRepoError(msg)
        if resp.status_code == 404:
            raise GitHubRepoError("Repository, branch, or file not found.")
        if resp.status_code >= 400:
            raise GitHubRepoError(redact_secrets(f"GitHub API error {resp.status_code}: {resp.text[:200]}", token))
        return resp.json(), rate

    def get_user(self, token: str) -> Tuple[Dict[str, Any], Dict[str, str]]:
        return self._get("/user", token)

    def list_repos(self, token: str) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
        repos, rate = self._get("/user/repos", token, {"sort": "updated", "per_page": 100, "affiliation": "owner,collaborator,organization_member"})
        return repos if isinstance(repos, list) else [], rate

    def list_branches(self, owner: str, repo: str, token: str) -> Tuple[List[str], Dict[str, str]]:
        data, rate = self._get(f"/repos/{owner}/{repo}/branches", token, {"per_page": 100})
        return [b["name"] for b in data if "name" in b], rate

    def fetch_tree_snapshot(self, owner: str, repo: str, branch: str, token: str) -> Dict[str, Any]:
        tree_data, rate = self._get(f"/repos/{owner}/{repo}/git/trees/{branch}", token, {"recursive": "1"})
        code_files, manifests, skipped = [], [], 0

        for entry in tree_data.get("tree", []):
            if entry.get("type") != "blob":
                continue
            path = entry.get("path", "")
            size = entry.get("size", 0)
            lower = path.lower()
            base = os.path.basename(lower)

            if any(f"/{d}" in f"/{lower}" or lower.startswith(d) for d in EXCLUDED_DIRS):
                skipped += 1
                continue
            if size > MAX_FILE_BYTES:
                skipped += 1
                continue
            if base in MANIFEST_FILES:
                manifests.append(path)
            ext = os.path.splitext(lower)[1]
            if ext in CODE_EXT_LANG:
                if len(code_files) < MAX_FILES_PER_SCAN:
                    code_files.append({"path": path, "language": CODE_EXT_LANG[ext], "size": size, "sha": entry.get("sha", "")})
                else:
                    skipped += 1

        return {
            "files": code_files,
            "manifests": manifests,
            "skipped_count": skipped,
            "truncated": bool(tree_data.get("truncated")),
            "rate": rate,
        }

    def fetch_file(self, owner: str, repo: str, path: str, ref: str, token: str) -> str:
        data, _ = self._get(f"/repos/{owner}/{repo}/contents/{path}", token, {"ref": ref})
        if data.get("encoding") != "base64":
            raise GitHubRepoError(f"Unsupported encoding for {path}")
        return base64.b64decode(data["content"]).decode("utf-8", errors="replace")

    @staticmethod
    def verify_webhook_signature(raw_body: bytes, signature_header: str, secret: str) -> bool:
        if not secret or not signature_header or not signature_header.startswith("sha256="):
            return False
        expected = "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature_header)