"""Silent gaps: something that is missing without any change that points at it.

The chain (chain.py) follows facts that changed. A product that was never put in the product list of a CVE record changes
nothing, so no comparison sees it. This module looks for one such silence, and only where three recorded sides leave no guess:

  1. the CVE record names the product in its own text;
  2. the product list of that same record leaves it out, while it does list another product of the same vendor. A list that
     says nothing ("n/a", "Multiple Products") or uses other names is not compared;
  3. NVD, which makes its own product list, counts the product as vulnerable.

A silence is a gap, not a verdict: the maker can have a reason. It is recorded as a hypothesis in the journal, the engine makes
a gap and a weightless seed of it, and the seed asks its own questions (follow_up). Loss or harm is never claimed.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .conclude import clean, en_date, sha256

PREFIX = "[silence]"
RECORD_CHANNELS = ("cve-services", "cvelist-git")
# CPE names that a vendor writes differently. Other names have to match as they are.
WRITTEN = {"iphone_os": ("iOS", "iPhone OS"), "mac_os_x": ("macOS", "OS X"), "mac_os": ("macOS",)}
QUESTION = "Which copies and tools took over the product list for {1}, and does anyone who matches on it miss {0}?"
OTHERWISE = "The maker can leave a product out on purpose, or cover it in another record."
NEXT = "Compare the maker's own advisory with the product list, and check whether your scanner matches on the CVE record or on NVD."


def key(name):
    return re.sub(r"[^a-z0-9]", "", str(name or "").lower())


def names_of(product):
    """The ways in which a CPE product name is written in a text."""
    plain = product.replace("\\", "")
    return WRITTEN.get(plain, (plain.replace("_", " "),))


def said(product, text):
    """How the text writes this product, or None when it does not name it."""
    for name in names_of(product):
        words = r"[\s_-]*".join(re.escape(w) for w in name.split())
        if m := re.search(rf"(?<![A-Za-z0-9]){words}(?![A-Za-z0-9])", text or "", re.I):
            return re.sub(r"\s+", " ", m[0])
    return None


def _words(name):
    return set(re.findall(r"[a-z0-9]+", str(name or "").lower()))


def lists(names, product, vendor=""):
    """Whether a product list holds this product. Also true when one name is part of the other: then it is not a silence."""
    own = names_of(product)
    return any((k := key(n)) and (o in k or (len(k) >= 4 and k in o)) for n in names for o in map(key, own)) or any(
        len(_words(o)) > 1 and _words(o) <= _words(n) | _words(vendor.replace("_", " ")) for n in names for o in own)


def missing(names, ranges, text):
    """[(CPE product, name in the text)] that the text and NVD name and the product list leaves out. Empty when it cannot be compared.

    Two ordinary cases are left alone: a system on which a listed application runs, and a part that the text places in a listed product.
    """
    shared = {(vendor, part) for part, vendor, product in ranges if lists(names, product, vendor)}
    out = []
    for part, vendor, product in ranges:
        if lists(names, product, vendor) or not {(vendor, "a"), (vendor, "o"), (vendor, "h")} & shared or not (told := said(product, text)):
            continue
        if part == "o" and not {(vendor, "o"), (vendor, "h")} & shared:
            continue
        if any(re.search(rf"\b{re.escape(told)} in (?:\w+ ){{0,3}}?{re.escape(n)}\b", text, re.I) for n in names):
            continue
        out.append((product, told))
    return out


def _doc(captures, digest):
    data = (Path(captures) / f"{digest}.bin").read_bytes()
    if sha256(data) != digest:
        raise ValueError("captured file does not match its hash")
    return json.loads(data)


def record_text(captures, digest):
    """The English description that the maker of the CVE record wrote, from the captured file."""
    rows = ((_doc(captures, digest).get("containers") or {}).get("cna") or {}).get("descriptions") or []
    return " ".join(str(r.get("value") or "") for r in rows if isinstance(r, dict) and str(r.get("lang", "")).lower().startswith("en"))


def _affected_names(value):
    """Product and package names in the CVE record's own list."""
    return [str(n) for row in json.loads(value) for n in row[1:3] if n and key(n) not in {"na", "unknown", "unspecified"}]


def _vulnerable(value):
    """[(part, vendor, product)] that NVD counts as vulnerable, each once."""
    parts = [r[0].split(":") for r in json.loads(value) if r[5]]
    return list(dict.fromkeys((p[2], p[3], p[4]) for p in parts if len(p) > 5))


def find(state, captures, records=None):
    """Every silence that the journal shows, per CVE record. Newest version of each side."""
    from .chain import _copies, _digest, channel_of
    from .public import expand
    out = []
    subjects = {o["record"] for o in state["observations"].values() if o["field"] == "cpe_ranges" and o["record"].startswith("CVE-")}
    for record in sorted(subjects if records is None else subjects & set(records)):
        nvd = _copies(state, "nvd-api", record, "cpe_ranges")
        own = next((rows for c in RECORD_CHANNELS if (rows := _copies(state, c, record, "cna_affected"))), None)
        if not nvd or not own:
            continue
        (list_id, listed), (nvd_id, ranges) = own[-1], nvd[-1]
        try:
            names = _affected_names(expand(listed["value"], _digest(listed), channel_of(listed), record, "cna_affected", captures))
            products = _vulnerable(expand(ranges["value"], _digest(ranges), "nvd-api", record, "cpe_ranges", captures))
            text = record_text(captures, _digest(listed))
        except (OSError, ValueError, TypeError, IndexError, AttributeError, KeyError):
            continue
        gone = missing(names, products, text)
        if not gone:
            continue
        own_date = next((o["value"] for _, o in reversed(_copies(state, channel_of(listed), record, "cna_updated_at")) if o["version_at"] == listed["version_at"]), None)
        out.append({"record": record, "missing": list(dict.fromkeys(s for _, s in gone)), "products": list(dict.fromkeys(p for p, _ in gone)),
                    "listed": list(dict.fromkeys(names)), "since": own_date, "list": (list_id, listed), "nvd": (nvd_id, ranges)})
    return out


def words(items):
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def statement(row):
    return (f"The CVE record of {row['record']} names {words(row['missing'])} in its text and leaves {'it' if len(row['missing']) == 1 else 'them'} out of its product list, "
            f"which holds {words(row['listed'][:8])}. NVD lists {words(row['missing'])} as vulnerable. Why is not established.")


def note(p):
    """Record each silence once as a hypothesis with its observations as context. The engine makes the gap and the seed."""
    if not any(c == "nvd-api" for _, c in p.obs):
        return
    for row in find(p.ledger.read()["state"], p.dir / "captures"):
        p.silences[row["record"]] = row
        p.claim("silence", statement(row), [row["list"][0], row["nvd"][0]])


def gap_of(state, record):
    """The engine's gap for the silence of this record, or None."""
    return next((gid for gid, g in reversed(list(state["gaps"].items())) if g.get("type") == "claim_evidence"
                 and any(state["claims"][b]["statement"].startswith(f"{PREFIX} The CVE record of {record} ") for b in g["basis"] if b in state["claims"])), None)


def asked_about(scope):
    """Whether the question is about affected versions, without a choice of publications that rules other places out."""
    return "versions" in (scope.get("focus") or []) and not scope.get("publishers")


def follow_up(record, listed, gap_id, basis):
    """What the seed asks next: who received the short list, and was it reported where CVE records are corrected?"""
    ask = {"kind": "search", "provider": "github-issues", "gap_id": gap_id, "basis": basis, "since": False, "priority": 1, "silent": True}
    name = re.sub(r"[^\w .+-]", " ", listed)[:60].strip()
    return [{**ask, "query": f'"{record}" "{name}"', "purpose": "downstream", "reason": "Did the short product list reach a public alert?"},
            {**ask, "query": f'repo:CVEProject/cvelistV5 "{record}"', "purpose": "reason", "reason": "Was the missing product reported where CVE records are corrected?"}]


def _issues(state, record, row, captures):
    """Public issues about this record that name a listed product: do they name the missing ones too?"""
    from .chain import _digest
    out = []
    for oid, o in state["observations"].items():
        m = re.fullmatch(r"issue_state:([\w.-]+/[\w.-]+)#(\d+)", o["field"])
        if not m or o["record"] != record or m[1].lower() == "cveproject/cvelistv5":
            continue
        try:
            doc = _doc(captures, _digest(o))
            text = f"{doc.get('title') or ''}\n{doc.get('body') or ''}"
        except (OSError, ValueError, AttributeError):
            continue
        told = [s for p in row["products"] if (s := said(p, text))]
        held = [n for n in row["listed"] if said(n, text)]
        if told or held:
            out.append((m[1], m[2], oid, o, told, held))
    return out


def _ordinary(state, row, now, lag):
    """The everyday explanations: the maker is still at work on the record, or the gap was already reported where records are corrected."""
    changed = [at for at in (_at(row["since"]),) if at]
    if changed and now and now - changed[0] <= lag:
        return "The maker changed its part of the record less than 72 hours ago, so the list can still follow."
    if any(s["provider"] == "github-issues" and s["query"].startswith("repo:CVEProject/cvelistV5 ") and row["record"] in s["query"] and s.get("hits")
           for s in state["discovery_searches"].values()):
        return "An issue where CVE records are corrected names this record already."
    return None


def _at(value):
    from .chain import _when
    return _when(value)


def chains(state, captures, reference):
    """The silences as rows of the chain, read back from the journal and the captured files only. Shaped like chain.build."""
    from .chain import LAG, PAGE, _copies, _digest, _station, _when
    from .public import expand
    out = []
    for row in find(state, captures):
        record, gone = row["record"], words(row["missing"])
        (list_id, listed), (nvd_id, ranges) = row["list"], row["nvd"]
        page = PAGE["cve-services"].format(record)
        since = f". The maker last changed its part on {en_date(row['since'][:10])}" if row["since"] else ""
        stations = [_station("N05", "CVE record, its text", record, "names", f"Names {gone}", listed, list_id, page),
                    _station("N05", "CVE record, its product list", record, "leaves_out", f"Lists only {words(row['listed'][:8])}{since}", listed, list_id, page),
                    _station("N07", "NVD, its own product list (CPE)", record, "names", f"Lists {gone}", ranges, nvd_id, PAGE["nvd-api"].format(record))]
        copies = _copies(state, "euvd", record, "vendor_affected")
        held = []
        if copies:
            oid, o = copies[-1]
            try:
                names = [str((r.get("product") or {}).get("name") or "") for r in json.loads(expand(o["value"], _digest(o), "euvd", record, "vendor_affected", captures))]
            except (ValueError, TypeError, AttributeError):
                names = []
            lost = any(not lists(names, p) for p in row["products"])
            verdict = "not_comparable" if not any(lists([n], x) for n in names for x in row["listed"]) else "leaves_out" if lost else "names"
            stations.append(_station("N09", "EUVD, its product list", record, verdict, "Lists " + (words(list(dict.fromkeys(n for n in names if n))[:8]) if any(names) else "no product by name"), o, oid,
                                     "https://euvd.enisa.europa.eu/"))
            held += ["EUVD"] if verdict == "leaves_out" else []
        else:
            stations.append(_station("N09", "EUVD, its product list", record, "not_seen", "Not seen in this run"))
        issues = _issues(state, record, row, captures)
        for repo, number, oid, o, told, _ in issues[:20]:
            stations.append(_station("N09", f"{repo} (GitHub issue #{number})", record, "names" if told else "leaves_out",
                                     f"Names {words(told)}" if told else "Names " + words([n for n in row["listed"]][:8]) + " only", o, oid, f"https://github.com/{repo}/issues/{number}"))
        short = sum(not told for *_, told, _ in issues)
        held += [f"{short} public {'issue' if short == 1 else 'issues'}"] if short else []
        out.append({"record": record, "label": "Affected products", "subject": "products", "gap": gap_of(state, record), "comparison_ids": [], "stations": stations,
                    "party": None, "terms": [row["missing"][0], row["listed"][0]], "ordinary": _ordinary(state, row, _when(reference), LAG),
                    "phenomena": ["omission"],
                    "title": clean(f"The CVE record of {record} names {gone} in its text and leaves {'it' if len(row['missing']) == 1 else 'them'} out of its product list."
                                   + (f" The same gap stands in {words(held)}." if held else ""), 400),
                    "question": clean(QUESTION.format(gone, record), 300), "next": NEXT,
                    "key": sha256("|".join([record, "products", *sorted(row["products"])]).encode())[:12]})
    return out
