"""What a CVE record says about versions, in a form that the browser can hold against the visitor's own version.

Nothing is decided here: the visitor's list never reaches this code. `fixes.status` stays the rule. src/lib/sil.versions.ts follows it
line by line, and a file with real records holds the two together (backend/scripts/version_cases.py).
"""
from __future__ import annotations

from . import fixes, what, who
from .conclude import clean

MAX_PRODUCTS, MAX_ROWS, MAX_TEXT = 40, 40, 60
STATES = ("affected", "unaffected", "unknown")
REGISTRIES = (("npmjs", "npm"), ("pkg:npm", "npm"), ("pypi", "pypi"), ("repo.maven", "maven"), ("pkg:maven", "maven"), ("packagist", "composer"), ("pkg:composer", "composer"),
              ("crates.io", "cargo"), ("pkg:cargo", "cargo"), ("pkg.go.dev", "go"), ("pkg:golang", "go"), ("rubygems", "gem"), ("pkg:gem", "gem"), ("nuget", "nuget"),
              ("wordpress.org", "wordpress"), ("access.redhat.com", "redhat"), ("catalog.redhat.com", "redhat"))


def _registry(entry):
    said = f"{entry.get('collectionURL') or ''} {entry.get('packageURL') or ''}".lower()
    return next((name for part, name in REGISTRIES if part in said), None)


def _rows(entry):
    """The ranges in the order of the record, or None when one of them cannot be compared."""
    out, lines = [], fixes.spans(entry)
    if lines is None:
        return None
    for v in lines:
        b = fixes.bounds(v)
        if not b or fixes.number(b[0]) is None or v.get("status") not in STATES or ("*" not in b[1:] and fixes.number(b[1] or b[2]) is None):
            return None
        end = "*" in b[1:]
        row = {"from": b[0], "before": None if end else b[1], "last": "*" if end else None if b[1] else b[2], "fixed": v.get("fixed"), "status": v["status"]}
        if fixes.hollow(v):
            return None               # the line holds no version and the text does not say what was meant
        if any(len(str(x)) > MAX_TEXT for x in row.values()):
            return None
        out.append(row)
    return out if len(out) <= MAX_ROWS else None


def listed(docs):
    """Every product that these records name, with its ranges. Empty when there are too many to give them all: a part could mislead."""
    out = []
    for doc in docs:
        record = str((doc.get("cveMetadata") or {}).get("cveId") or "")
        for a in fixes.affected(doc):
            if not record or what.norm(a.get("product") or a.get("packageName")) in what.NOBODY:
                continue
            rows, default = _rows(a), a.get("defaultStatus") if a.get("defaultStatus") in STATES else "unknown"
            maker = "" if who._plain(str(a.get("vendor") or "")) in what.NOBODY else str(a.get("vendor") or "")
            entry = {"record": record, "maker": clean(maker, 120) or None, "product": clean(what._plainly(str(a.get("product") or a.get("packageName"))) + (a.get("only") or ""), 200),
                     "package": clean(str(a.get("packageName") or ""), 200) or None, "registry": _registry(a),
                     # Without a range and without a word about the rest, the record says nothing about versions.
                     "clear": rows is not None and bool(rows or default != "unknown"), "default": default, "rows": rows or []}
            if entry["product"] and entry not in out:
                out.append(entry)
    return out if len(out) <= MAX_PRODUCTS else []


def schema(text, arr, opt, boolean):
    return arr({"record": text(40), "maker": opt(text(120)), "product": text(200), "package": opt(text(200)), "registry": opt(text(20)), "clear": boolean, "default": text(12),
                "rows": arr({"from": text(MAX_TEXT), "before": opt(text(MAX_TEXT)), "last": opt(text(MAX_TEXT)), "fixed": opt(text(MAX_TEXT)), "status": text(12)}, MAX_ROWS)}, MAX_PRODUCTS)

