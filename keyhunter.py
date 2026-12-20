#!/usr/bin/env python3
"""
keyhunter — hunt API keys / secrets across GitHub & GitLab, git repos, websites, CSV.

Sources (combine any):
  --csv FILE        CSV avec colonnes name,url,stars,description
  --repos-file F    Un URL de repo par ligne (# commentaires)
  --repo URL        Un repo (répétable : --repo A --repo B)
  --org ORG         Tous les repos d'une org GitHub
  --user USER       Tous les repos d'un user GitHub
  --group GROUP     Tous les projets d'un groupe GitLab
  --path PATH       Un repo git local (historique complet)
  --url URL         Crawl d'un site (JS, .env, etc.)
  --query QUERY     Recherche globale (GitHub code search + grep.app)

Options:
  --verify          Vérifie les clés contre les providers live
  --format FMT      text | json | tsv (défaut: text)
  --output FILE     Écrit dans FILE au lieu de stdout
  --show-secrets    Affiche les secrets en clair (défaut: redacted)
  --keys-file FILE  Fichier où sauvegarder les secrets (défaut: keys.txt)
  --keys-format F   txt | json (défaut: txt)
  --no-keys-file    Ne pas écrire de fichier de clés
  --keys-overwrite  Écrase le fichier de clés au lieu d'ajouter
  --patterns FILE   Patterns custom (name<TAB>regex par ligne)
  --list-detectors  Liste les détecteurs et quitte
  --token TOKEN     Token API (ou GITHUB_TOKEN / GITLAB_TOKEN)
  --max-repos N     Cap repos par org/user/search (défaut: 10)
  --max-js N        Cap JS par crawl --url (défaut: 25)

Exemples:
  keyhunter.py --csv public_repos.csv --verify --format json --output findings.json
  keyhunter.py --repo https://github.com/org/r1 --repo https://github.com/org/r2
  keyhunter.py --path ./repo --show-secrets
  keyhunter.py --url https://example.com --verify
"""

import argparse
import os
import sys
from pathlib import Path

from keyhunter import detectors as det_mod
from keyhunter import keystore, report, scanner, sources, verify


def build_parser():
    p = argparse.ArgumentParser(
        prog="keyhunter",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    src = p.add_argument_group("sources")
    src.add_argument("--csv", type=Path, help="CSV name,url,stars,description")
    src.add_argument("--repos-file", type=Path, help="Fichier d'URLs (1/ligne)")
    src.add_argument("--repo", action="append", default=[], help="URL de repo (répétable)")
    src.add_argument("--org", help="Org GitHub")
    src.add_argument("--user", help="User GitHub")
    src.add_argument("--group", help="Groupe GitLab")
    src.add_argument("--path", type=Path, help="Repo git local")
    src.add_argument("--url", help="URL de site à crawler")
    src.add_argument("--query", help="Recherche globale")

    opt = p.add_argument_group("options")
    opt.add_argument("--verify", action="store_true", help="Vérification live")
    opt.add_argument("--format", choices=["text", "json", "tsv"], default="text")
    opt.add_argument("--output", type=Path, help="Fichier de sortie")
    opt.add_argument("--show-secrets", action="store_true",
                     help="Affiche les secrets (défaut: redacted)")
    opt.add_argument("--patterns", type=Path, help="Patterns custom")
    opt.add_argument("--list-detectors", action="store_true")
    opt.add_argument("--token", help="Token API")
    opt.add_argument("--max-repos", type=int, default=10)
    opt.add_argument("--max-js", type=int, default=25)
    opt.add_argument("--keys-file", type=Path, default=None,
                     help="Fichier où sauvegarder les secrets (défaut: keys.txt)")
    opt.add_argument("--keys-format", choices=["txt", "json"], default="txt",
                     help="Format du fichier de clés (défaut: txt)")
    opt.add_argument("--no-keys-file", action="store_true",
                     help="Ne pas écrire de fichier de clés")
    opt.add_argument("--keys-overwrite", action="store_true",
                     help="Écrase le fichier de clés au lieu d'ajouter")
    return p


def load_detectors(args):
    dets = list(det_mod.BUILTIN)
    if args.patterns:
        try:
            custom = det_mod.load_custom(args.patterns)
        except OSError as exc:
            sys.exit(f"keyhunter: {args.patterns}: {exc}")
        if custom:
            dets = custom
            print(f"[info] {len(custom)} custom patterns", file=sys.stderr)
    return dets


def collect_repo_urls(args, gh_token, gl_token):
    urls = []

    if args.csv:
        try:
            urls += sources.read_csv_urls(args.csv)
        except (OSError, ValueError) as exc:
            sys.exit(f"keyhunter: {args.csv}: {exc}")
        print(f"[csv] {args.csv}: {len(urls)} repos", file=sys.stderr)

    if args.repos_file:
        try:
            extra = sources.read_url_file(args.repos_file)
        except OSError as exc:
            sys.exit(f"keyhunter: {args.repos_file}: {exc}")
        urls += extra
        print(f"[repos-file] {args.repos_file}: {len(extra)} repos", file=sys.stderr)

    urls += list(args.repo)

    if args.org:
        r = sources.github_org_repos(args.org, gh_token)
        print(f"[org] {args.org}: {len(r)} repos (cap {args.max_repos})", file=sys.stderr)
        urls += r[:args.max_repos]

    if args.user:
        r = sources.github_user_repos(args.user, gh_token)
        print(f"[user] {args.user}: {len(r)} repos (cap {args.max_repos})", file=sys.stderr)
        urls += r[:args.max_repos]

    if args.group:
        r = sources.gitlab_group_projects(args.group, gl_token)
        print(f"[gitlab] {args.group}: {len(r)} projets (cap {args.max_repos})",
              file=sys.stderr)
        urls += r[:args.max_repos]

    if args.query:
        r = sources.global_search(args.query, gh_token)
        print(f"[search] '{args.query}': {len(r)} repos (cap {args.max_repos})",
              file=sys.stderr)
        urls += [f"https://github.com/{name}.git" for name in r[:args.max_repos]]

    seen, unique = set(), []
    for u in urls:
        if u not in seen:
            seen.add(u)
            unique.append(u)
    return unique


def main(argv=None):
    ap = build_parser()
    args = ap.parse_args(argv)

    if args.list_detectors:
        for d in det_mod.BUILTIN:
            print(f"{d.name}\t{d.pattern.pattern}")
        return 0

    detectors = load_detectors(args)
    gh_token = args.token or os.environ.get("GITHUB_TOKEN")
    gl_token = args.token or os.environ.get("GITLAB_TOKEN")

    findings, errors = [], []

    def run_repo(url, label=None):
        try:
            res = scanner.scan_repo_url(url, detectors, label=label)
        except Exception as exc:
            errors.append({"error": f"unexpected: {exc}", "source": {"repo": label or url}})
            return
        for f in res:
            (errors if "error" in f else findings).append(f)

    repo_urls = collect_repo_urls(args, gh_token, gl_token)
    if repo_urls:
        print(f"[scan] {len(repo_urls)} repo(s)", file=sys.stderr)
        for url in repo_urls:
            print(f"  - {url}", file=sys.stderr)
            run_repo(url)

    if args.path:
        try:
            res = scanner.scan_git_history(
                str(args.path), detectors,
                {"type": "local-git", "path": str(args.path)},
            )
        except Exception as exc:
            errors.append({"error": f"unexpected: {exc}",
                           "source": {"path": str(args.path)}})
        else:
            for f in res:
                (errors if "error" in f else findings).append(f)

    if args.url:
        try:
            res = scanner.crawl_url(args.url, detectors, args.max_js)
        except Exception as exc:
            errors.append({"error": f"unexpected: {exc}", "source": {"url": args.url}})
        else:
            for f in res:
                (errors if "error" in f else findings).append(f)

    if not findings and not errors:
        print("[info] aucun résultat (ou aucune source fournie — voir --help)",
              file=sys.stderr)

    findings = report.dedupe(findings)
    if args.verify and findings:
        print(f"[verify] {len(findings)} findings...", file=sys.stderr)
        findings = verify.verify_all(findings)

    if not args.no_keys_file and findings:
        try:
            saved_path, n_saved = keystore.save_keys(
                findings, path=args.keys_file, fmt=args.keys_format,
                append=not args.keys_overwrite, show_context=False,
            )
            print(f"[keys] {n_saved} secret(s) → {saved_path}", file=sys.stderr)
        except OSError as exc:
            print(f"[keys] erreur écriture: {exc}", file=sys.stderr)

    text = report.render(findings + errors, args.format,
                         show_secrets=args.show_secrets)
    report.write_output(text, args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
