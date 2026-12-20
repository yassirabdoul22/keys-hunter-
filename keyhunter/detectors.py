"""Détecteurs de secrets : patterns regex + scan de texte."""

import re
import sys
from dataclasses import dataclass


@dataclass(frozen=True)
class Detector:
    name: str
    pattern: re.Pattern
    group: int = 0

    def find(self, text: str):
        for m in self.pattern.finditer(text):
            try:
                raw = m.group(self.group)
            except IndexError:
                raw = m.group(0)
            raw = raw.strip().strip("\"'")
            if len(raw) >= 8:
                yield raw, text[max(0, m.start() - 50):m.end() + 50].replace("\n", " ")


RAW_DETECTORS = [
    ("aws-access-key-id",       r"A(?:KIA|SIA|3LTA|NPA|BCA|4CCA|5CRA|ASIA)[0-9A-Z]{16}", 0),
    ("aws-secret-access-key",   r"(?i)(?:aws|amazon).{0,40}?secret.{0,40}?['\"\s]*[:=]\s*['\"]?([0-9a-zA-Z/+=]{40})", 1),
    ("stripe-live-secret-key",  r"sk_live_[0-9a-zA-Z]{24,}", 0),
    ("stripe-live-restricted",  r"rk_live_[0-9a-zA-Z]{24,}", 0),
    ("stripe-test-secret-key",  r"sk_test_[0-9a-zA-Z]{24,}", 0),
    ("stripe-publishable-key",  r"pk_live_[0-9a-zA-Z]{24,}", 0),
    ("github-personal-token",   r"ghp_[0-9A-Za-z]{36}", 0),
    ("github-oauth-token",      r"gho_[0-9A-Za-z]{36}", 0),
    ("github-fine-grained-pat", r"github_pat_[0-9A-Za-z_]{82}", 0),
    ("github-app-token",        r"(?:ghs|ghu|ghr)_[0-9A-Za-z]{36}", 0),
    ("slack-bot-token",         r"xoxb-[0-9A-Za-z-]{10,}", 0),
    ("slack-user-token",        r"xoxp-[0-9A-Za-z-]{10,}", 0),
    ("slack-webhook-url",       r"https://hooks\.slack\.com/services/T[0-9A-Za-z_]+/B[0-9A-Za-z_]+/[0-9A-Za-z_]+", 0),
    ("google-api-key",          r"AIza[0-9A-Za-z\-_]{35}", 0),
    ("google-oauth-client-id",  r"[0-9]{6,}-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com", 0),
    ("openai-api-key",          r"sk-(?:proj-|svcacct-)?[0-9A-Za-z_-]{32,}", 0),
    ("gitlab-pat",              r"glpat-[0-9A-Za-z\-_]{20}", 0),
    ("twilio-account-sid",      r"AC[0-9a-fA-F]{32}", 0),
    ("twilio-api-key",          r"SK[0-9a-fA-F]{32}", 0),
    ("sendgrid-api-key",        r"SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}", 0),
    ("mailgun-api-key",         r"key-[0-9a-zA-Z]{32}", 0),
    ("square-access-token",     r"sq0atp-[0-9A-Za-z\-_]{22}", 0),
    ("square-oauth-secret",     r"sq0csp-[0-9A-Za-z\-_]{43}", 0),
    ("heroku-api-key",          r"(?i)heroku.{0,30}?key.{0,30}['\"\s]*[:=]\s*['\"]?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", 1),
    ("npm-token",               r"npm_[0-9A-Za-z]{36}", 0),
    ("pypi-token",              r"pypi-A...vcmc[0-9A-Za-z_-]{50,}", 0),
    ("discord-webhook-url",     r"https://discord(?:app)?\.com/api/webhooks/[0-9]+/[0-9A-Za-z_-]+", 0),
    ("telegram-bot-token",      r"[0-9]{8,10}:AA[0-9A-Za-z_-]{33}", 0),
    ("digitalocean-token",      r"dop_v1_[0-9a-f]{64}", 0),
    ("cloudflare-api-token",    r"(?i)cloudflare.{0,30}?token.{0,30}['\"\s]*[:=]\s*['\"]?([0-9a-zA-Z\-_]{30,60})", 1),
    ("generic-api-key",         r"(?i)(?:api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?token)\s*[:=]\s*['\"]([0-9a-zA-Z_\-]{16,64})['\"]", 1),
    ("generic-password",        r"(?i)(?:password|passwd|pwd)\s*[:=]\s*['\"]([^\s'\"]{8,64})['\"]", 1),
]

BUILTIN = [Detector(n, re.compile(p), g) for n, p, g in RAW_DETECTORS]


def load_custom(path):
    out = []
    with open(path, encoding="utf-8") as fh:
        for i, line in enumerate(fh):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "\t" in line:
                name, regex = line.split("\t", 1)
            else:
                name, regex = f"custom-{i}", line
            try:
                out.append(Detector(name.strip(), re.compile(regex), 0))
            except re.error as exc:
                print(f"[warn] bad regex {name!r}: {exc}", file=sys.stderr)
    return out


def scan_text(text, detectors, source):
    findings = []
    for det in detectors:
        for secret, ctx in det.find(text):
            findings.append({
                "detector": det.name,
                "secret": secret,
                "context": ctx,
                "source": source,
            })
    return findings
