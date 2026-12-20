"""Énumération des sources : CSV, GitHub, GitLab, fichiers de repos."""

import csv
import urllib.parse

from .http import http_get_json


def gh_headers(token):
    h = {"Accept": "application/vnd.github+json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def read_csv_urls(path):
    urls = []
    with open(path, encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh, strict=True)
        header = reader.fieldnames or []
        expected = {"name", "url", "stars", "description"}
        if set(header) != expected or len(header) != 4:
            raise ValueError("CSV doit avoir les colonnes name,url,stars,description")
        for row in reader:
            if None in row or any(row[f] is None for f in ("name", "url", "stars")):
                raise ValueError(f"ligne {reader.line_num}: 4 colonnes attendues")
            try:
                int(row["stars"])
            except ValueError:
                raise ValueError(f"ligne {reader.line_num}: stars doit être un entier")
            urls.append(row["url"].strip())
    return urls


def read_url_file(path):
    urls = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                urls.append(line)
    return urls


def _github_repos(prefix, token):
    repos, page = [], 1
    while True:
        data = http_get_json(
            f"https://api.github.com/{prefix}/repos?per_page=100&page={page}",
            gh_headers(token),
        )
        if not data or not isinstance(data, list):
            break
        repos += [r["clone_url"] for r in data if r.get("clone_url")]
        if len(data) < 100:
            break
        page += 1
    return repos


def github_org_repos(org, token):
    return _github_repos(f"orgs/{org}", token)


def github_user_repos(user, token):
    return _github_repos(f"users/{user}", token)


def gitlab_group_projects(group, token):
    projects, page = [], 1
    while True:
        url = (f"https://gitlab.com/api/v4/groups/{urllib.parse.quote(group)}"
               f"/projects?per_page=100&page={page}&include_subgroups=true")
        data = http_get_json(url, {"PRIVATE-TOKEN": token} if token else {})
        if not data or not isinstance(data, list):
            break
        projects += [p["http_url_to_repo"] for p in data if p.get("http_url_to_repo")]
        if len(data) < 100:
            break
        page += 1
    return projects


def global_search(query, token):
    repos = []
    data = http_get_json(
        f"https://api.github.com/search/code?q={urllib.parse.quote(query)}&per_page=100",
        gh_headers(token),
    )
    if data and data.get("items"):
        for it in data["items"]:
            fn = it.get("full_name")
            if fn and fn not in repos:
                repos.append(fn)
    data = http_get_json(f"https://grep.app/api/search?q={urllib.parse.quote(query)}")
    if data:
        for h in (data.get("hits", {}).get("hits") or []):
            repo = h.get("_source", {}).get("repo", {}).get("raw")
            if repo and repo not in repos:
                repos.append(repo)
    return repos
