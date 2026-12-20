"""Rendu des résultats : text, json, tsv."""

import json
import sys
from collections import Counter


def dedupe(findings):
    seen, out = {}, []
    for f in findings:
        if "error" in f:
            out.append(f)
            continue
        key = (f["detector"], f["secret"])
        if key in seen:
            seen[key]["count"] = seen[key].get("count", 1) + 1
            continue
        f["count"] = 1
        seen[key] = f
        out.append(f)
    return out


def _public(f, show_secrets):
    if "error" in f:
        return {"error": f["error"], "source": f.get("source")}
    return {
        "detector": f["detector"],
        "source": f["source"],
        "count": f.get("count", 1),
        "verified": f.get("verified"),
        "secret": f["secret"] if show_secrets else "[REDACTED]",
    }


def render(findings, fmt, show_secrets=False):
    report = [_public(f, show_secrets) for f in findings]

    if fmt == "json":
        return json.dumps(report, indent=2, default=str)

    if fmt == "tsv":
        lines = ["detector\tsecret\tverified\tsource"]
        for f in report:
            if "error" in f:
                lines.append(f"ERROR\t-\t-\t{json.dumps(f['source'], default=str)}")
            else:
                lines.append("\t".join([
                    f["detector"], f["secret"],
                    str(f.get("verified", "")),
                    json.dumps(f["source"], default=str),
                ]))
        return "\n".join(lines)

    errs = [f for f in report if "error" in f]
    good = [f for f in report if "error" not in f]
    c = Counter(f["detector"] for f in good)
    verified = sum(1 for f in good if f.get("verified"))
    lines = [f"Total findings: {len(good)}  |  verified live: {verified}"
             + (f"  |  errors: {len(errs)}" if errs else ""), ""]
    if c:
        lines.append("By detector:")
        for det, n in c.most_common():
            lines.append(f"  {det:<28} {n}")
        lines.append("")
    if good:
        lines.append("Findings:")
        for f in good:
            vtag = {True: "VERIFIED", False: "INVALID", None: "unverified"}.get(
                f.get("verified"), "?")
            lines.append(f"  [{f['detector']}] ({vtag}) {f['secret']}")
            lines.append(f"      source: {json.dumps(f['source'], default=str)}")
    if errs:
        lines.append("Errors:")
        for f in errs:
            lines.append(f"  {f['error']}  (source: {json.dumps(f['source'], default=str)})")
    return "\n".join(lines)


def write_output(text, path=None):
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"[output] wrote to {path}", file=sys.stderr)
    else:
        print(text)
