"""Sauvegarde des secrets trouvés dans un fichier local."""

import datetime
import json
from pathlib import Path


def _default_path():
    here = Path(__file__).resolve().parent
    root = here.parent
    return root / "keys.txt"


def save_keys(findings, path=None, fmt="txt", append=True, show_context=False):
    if path is None:
        path = _default_path()
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    seen, unique = set(), []
    for f in findings:
        if "error" in f or "secret" not in f:
            continue
        key = (f["detector"], f["secret"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)

    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if fmt == "json":
        entries = [{
            "detector": f["detector"],
            "secret": f["secret"],
            "source": f.get("source"),
            "count": f.get("count", 1),
            "verified": f.get("verified"),
            "found_at": now,
        } for f in unique]
        if append and path.exists():
            try:
                existing = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(existing, list):
                    existing = []
            except Exception:
                existing = []
            existing.extend(entries)
            entries = existing
        path.write_text(json.dumps(entries, indent=2, default=str) + "\n",
                        encoding="utf-8")
        return path, len(unique)

    lines = []
    if not append or not path.exists():
        lines.append(f"# keyhunter — secrets trouvés — {now}")
        lines.append("# format: detector | secret | verified | source")
    for f in unique:
        vtag = {True: "VERIFIED", False: "INVALID", None: "unverified"}.get(
            f.get("verified"), "unverified")
        src = json.dumps(f.get("source"), default=str)
        lines.append(f"{f['detector']} | {f['secret']} | {vtag} | {src}")
        if show_context and f.get("context"):
            lines.append(f"    context: {f['context'][:200]}")
    mode = "a" if append else "w"
    with open(path, mode, encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return path, len(unique)
