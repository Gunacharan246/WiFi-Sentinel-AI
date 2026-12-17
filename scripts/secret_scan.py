"""Pre-commit / pre-push secret and sensitive-file scanner for WiFi Sentinel AI."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

FORBIDDEN_FILENAMES = {
    ".env",
    "keystore.properties",
    "google-services.json",
    "id_rsa",
    "id_ed25519",
}

FORBIDDEN_EXTENSIONS = {
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".db",
    ".sqlite",
    ".sqlite3",
}

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    (
        "Hardcoded Secret Assignment",
        re.compile(
            r"(?i)\b(?:jwt_secret_key|api_key|secret_key|wifi_password|psk)\s*[:=]\s*['\"](?!CHANGE_ME|test|example|placeholder|<)[^'\"]{12,}['\"]"
        ),
    ),
]

SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "build", ".gradle", "node_modules"}


def iter_candidate_files(root: Path, staged_only: bool = False) -> list[Path]:
    """Return tracked/workspace files to scan, skipping virtualenvs and build caches."""
    if staged_only:
        proc = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            return [root / line.strip() for line in proc.stdout.splitlines() if line.strip()]

    files: list[Path] = []
    for path in root.rglob("*"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file():
            files.append(path)
    return files


def scan_paths(root: Path, paths: list[Path]) -> list[str]:
    """Scan a list of file paths and return human-readable violation strings."""
    findings: list[str] = []
    for file_path in paths:
        rel = file_path.relative_to(root).as_posix()
        name = file_path.name
        suffix = file_path.suffix.lower()

        if name in FORBIDDEN_FILENAMES and rel != ".env.example":
            findings.append(f"[FORBIDDEN_FILE] {rel}")
            continue
        if suffix in FORBIDDEN_EXTENSIONS:
            findings.append(f"[FORBIDDEN_EXT] {rel}")
            continue

        if suffix in {".png", ".jpg", ".jpeg", ".ico", ".pdf", ".joblib", ".pyc"}:
            continue

        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError as exc:
            findings.append(f"[READ_ERROR] {rel}: {exc}")
            continue

        if name == "secret_scan.py" or name == "test_secret_scan.py":
            continue

        for line_no, line in enumerate(text.splitlines(), start=1):
            for label, pattern in SECRET_PATTERNS:
                if pattern.search(line):
                    findings.append(f"[{label}] {rel}:{line_no}")
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan WiFi Sentinel AI for exposed secrets.")
    parser.add_argument("--staged", action="store_true", help="Scan only git staged files.")
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    paths = iter_candidate_files(root, staged_only=args.staged)
    findings = scan_paths(root, paths)

    if findings:
        print("SECRET SCAN FAILED — potential issues found:")
        for item in findings:
            print(f"  - {item}")
        return 1

    print(f"SECRET SCAN PASSED — {len(paths)} file(s) inspected, 0 issues found.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
