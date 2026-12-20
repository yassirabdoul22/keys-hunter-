"""Scanners : git history, clone distant, crawl web."""

import os
import re
import subprocess
import tempfile
import urllib.parse

from .detectors import scan_text
from .http import http_request

COMMON_SECRET_PATHS = [
    ".env", ".env.local", ".env.production", ".env.backup",
    ".git/config", ".git/HEAD",
    "config.json", "config.js", "secrets.json", "credentials.json",
    "wp-config.php.bak", "backup.zip", "db.sql",
    "robots.txt", "sitemap.xml",
]


def _git(args, timeout=600):
    try:
        proc = subprocess.run(args, capture_output=True, timeout=timeout)
    except FileNotFoundError:
        return 127, b"", "git not installed"
    except subprocess.TimeoutExpired:
        return -1, b"", f"command timed out (>{timeout}s)"
    return proc.returncode, proc.stdout, proc.stderr.decode("utf-8", "replace").strip()


def scan_git_history(path, detectors, source):
    rc, out, err = _git([
        "git", "-C", path, "log", "-p", "--all", "--no-color",
        "--no-ext-diff", "--no-textconv",
    ])
    if rc != 0 and not out:
        return [{"error": err[:200] or "git log failed", "source": source}]
    if not out:
        return [{"error": "empty git log output (no commits?)", "source": source}]
    text = out.decode("utf-8", "replace")
    return scan_text(text, detectors, source)


def scan_repo_url(url, detectors, label=None):
    label = label or url
    src = {"type": "git-repo", "repo": label}
    with tempfile.TemporaryDirectory() as td:
        dest = os.path.join(td, "repo.git")
        rc, _, err = _git(["git", "clone", "--mirror", url, dest])
        if rc != 0:
            return [{"error": err[:200] or f"clone failed: {label}", "source": src}]
        return scan_git_history(dest, detectors, src)


def crawl_url(base, detectors, max_js=25):
    findings = []
    status, html = http_request(base)
    if status is None:
        return [{"error": f"fetch failed: {html}", "source": {"url": base}}]
    findings += scan_text(html, detectors, {"type": "web-page", "url": base})

    js_files = set(re.findall(r'src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', html))
    for p in COMMON_SECRET_PATHS:
        u = urllib.parse.urljoin(base, p)
        s, b = http_request(u)
        if s == 200 and b:
            findings += scan_text(b, detectors, {"type": "web-file", "url": u})

    for j in list(js_files)[:max_js]:
        u = urllib.parse.urljoin(base, j)
        s, b = http_request(u)
        if s == 200 and b:
            findings += scan_text(b, detectors, {"type": "web-js", "url": u})
    return findings
