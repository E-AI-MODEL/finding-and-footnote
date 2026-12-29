"""What can happen, and to which products, read from the record itself.

Three things, each with its own standing, and never mixed:
  says      what the severity code of this record says that somebody can do, and with which access;
  kinds     what this kind of weakness can lead to in general, from MITRE's CWE list. That is no statement about this product;
  products  every product that the record counts as affected.
Nothing here says that it happened, or who uses a product: no record holds that. A record without a code and without a kind gives nothing.
"""
from __future__ import annotations

import re

from . import who
from .conclude import clean
from .weaknesses import WEAKNESSES

# The closed set of technical impacts of the CWE list, in everyday words. "Other" and "Varies by Context" say nothing, so they are left out.
WORDS = {
    "Execute Unauthorized Code or Commands": "run their own code or commands", "Read Application Data": "read data in the program", "Modify Application Data": "change data in the program",
    "Read Files or Directories": "read files", "Modify Files or Directories": "change files", "Read Memory": "read memory", "Modify Memory": "change memory",
    "Bypass Protection Mechanism": "get past a protection", "Gain Privileges or Assume Identity": "get more rights or act as somebody else", "Alter Execution Logic": "change how the program behaves",
    "DoS: Crash, Exit, or Restart": "make it crash or restart", "DoS: Resource Consumption (CPU)": "use up the processor", "DoS: Resource Consumption (Memory)": "use up the memory",
    "DoS: Resource Consumption (Other)": "use up its resources", "DoS: Instability": "make it unstable", "DoS: Amplification": "make an attack on others larger", "Hide Activities": "hide what they do",
    "Unexpected State": "bring it into an unexpected state", "Reduce Performance": "make it slow", "Reduce Reliability": "make it less reliable",
}
KINDS, PRODUCTS = 2, 24


def _kinds(doc):
    c = doc.get("containers") or {}
    parts = [c.get("cna") or {}, *(a for a in c.get("adp") or [] if isinstance(a, dict))]
    found = [str(d.get("cweId") or "") for part in parts for t in part.get("problemTypes") or [] if isinstance(t, dict) for d in t.get("descriptions") or [] if isinstance(d, dict)]
    out = []
    for ident in dict.fromkeys(found):
        row = WEAKNESSES.get(int(ident[4:])) if re.fullmatch(r"CWE-\d{1,5}", ident) else None
        can = [WORDS[i] for i in row[1] if i in WORDS] if row else []
        if can:
            out.append({"id": ident, "name": clean(row[0], 200), "can": can, "url": f"https://cwe.mitre.org/data/definitions/{ident[4:]}.html"})
    return out[:KINDS]


def _name(vendor, product):
    """The maker goes with the product, unless the product already starts with it."""
    v, p = str(vendor or "").strip(), str(product or "").strip()
    return p if who._plain(v) in {"", "na", "unknown", "unspecified"} or p.lower().startswith(v.lower()) else f"{v} {p}"


def _products(docs):
    from . import early, fixes
    out = []
    for doc in docs:
        for key, entry in fixes._entries(doc).items():
            if fixes._name(key) and fixes._name(key).lower() != "n/a" and (entry.get("defaultStatus") == "affected" or any(v.get("status") == "affected" for v in entry.get("versions") or [])):
                out += early._short([_name(key[0], key[1] or key[2])])
    return list(dict.fromkeys(clean(p, 200) for p in out if p))


def of(record, doc, docs=()):
    """What this record gives, or None when it gives nothing."""
    from . import fixes
    rating = fixes._rating(doc)
    says, kinds, products = who.effect(rating[2]) if rating else "", _kinds(doc), _products([doc, *docs])
    if not says and not kinds:
        return None
    return {"record": record, "says": clean(says, 300) or None, "by": clean(rating[1], 160) if says else None, "kinds": kinds, "products": products[:PRODUCTS], "product_count": len(products)}


def report(state, captures, records):
    """For records that somebody asked about or that a golden nugget is about."""
    from . import fixes
    seen = fixes._versions(state, captures)
    return [e for r in dict.fromkeys(records) if r in seen and (e := of(r, seen[r][-1][1]))][:12]


def schema(text, arr, opt, number):
    """The strict shape, mirrored in src/lib/sil.schema.ts."""
    return {"record": text(40), "says": opt(text(300)), "by": opt(text(160)), "kinds": arr({"id": text(12), "name": text(200), "can": arr(text(80), 20), "url": text(100)}, KINDS), "products": arr(text(200), PRODUCTS), "product_count": number}
