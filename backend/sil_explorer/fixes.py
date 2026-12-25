"""News that has not reached everyone: a version that counted as the fix, and no longer does.

Someone who updated to that version did what the record said, and is affected all the same. Nothing tells them: the vulnerability
is old, its score did not change, and copies of the record can go on naming the old version for months.

Four steps, each on captured files:
  1. notice: the commits of the CVE list name every changed record. Their patches show where the end of an affected range moved;
  2. read: both versions of the record itself. By the rules of the CVE Record Format, was this version outside every affected
     range, and is it inside one now, also in the newest version that was read? Numbers that cannot be compared are left alone;
  3. confirm: does a second place name the record together with both versions, or does another source count the old one as affected?
  4. compare: which source that was read still gives the old version as the end of the range?

Steps 1 and 2 alone make news with one source. Only with step 3 it is an alert. No model takes part and nothing is guessed. The
text names no attack and no damage; the rating is the one that the author of the record gave.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .conclude import clean, en_date, sha256

READS, FOLLOWED, CHECKS, MAX_ROWS, MOST_IN_ONE = 4, 3, 2, 12, 100
UPDATED = re.compile(r"-\s*\d+ updated CVEs?:([^\n]*)")
CVE = re.compile(r"CVE-\d{4}-\d{4,}")
BOUND = re.compile(r'^-\s*"lessThan": "([^"]{1,60})"', re.M)
CHECK = re.compile(r"^Fix check ([0-9a-f]{12}): capture ([0-9a-f]{64})$")
VERSION = re.compile(r"v?(\d{1,9}(?:\.\d{1,9}){0,4})(?:[-.]?(a|alpha|b|beta|rc)[-.]?(\d{1,4})?)?", re.I)
STAGE = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "rc": 2}


def number(value):
    """A version as something that can be compared, or None. Only plain numbers, with alpha, beta or rc behind them."""
    m = VERSION.fullmatch(str(value))
    if not m:
        return None
    parts = tuple(int(x) for x in m[1].split("."))
    return parts + (0,) * (5 - len(parts)), STAGE[m[2].lower()] if m[2] else 3, int(m[3] or 0)


def status(entry, version):
    """(status of this version by the rules of the format, the end of the affected range it is in). (None, None) when a bound cannot be compared."""
    at, said, end = number(version), entry.get("defaultStatus") or "unknown", None
    if at is None:
        return None, None
    for v in entry.get("versions") or []:
        low = ((0,) * 5, 0, 0) if str(v.get("version")) in {"0", "*", "unspecified"} else number(v.get("version"))
        before, last = v.get("lessThan"), v.get("lessThanOrEqual")
        top = number(before or last) if (before or last) not in {None, "*"} else None
        if low is None or v.get("changes") or ((before or last) not in {None, "*"} and top is None):
            return None, None
        inside = at == low if not (before or last) else low <= at and ("*" in {before, last} or (at < top if before else at <= top))
        if inside:
            said, end = v.get("status"), before
    return said, end


def _entries(doc):
    return {(str(a.get("vendor") or ""), str(a.get("product") or ""), str(a.get("packageName") or "")): a
            for a in (((doc.get("containers") or {}).get("cna") or {}).get("affected") or []) if isinstance(a, dict)}


def withdrawn(old, new):
    """[(product, version that ended the affected range before and is affected now, the version that ends it now)]."""
    before, after, out = _entries(old), _entries(new), []
    for key in before.keys() & after.keys():
        ends = {v["lessThan"] for v in before[key].get("versions") or [] if v.get("status") == "affected" and v.get("lessThan") not in {None, "*"}}
        for version in sorted((v for v in ends if number(v)), key=number):
            was, (now, end) = status(before[key], version)[0], status(after[key], version)
            if was in {"unaffected", "unknown"} and now == "affected":
                out.append((key[1] or key[2] or key[0], version, end if end != "*" else None))
    return sorted(out, key=lambda r: (r[0], number(r[1])))


# ---------------------------------------------------------------- 1. notice
def candidates(doc):
    """Records in one captured commit whose patch takes away the end of a range. A hint about where to look, never a finding."""
    out = []
    for f in doc.get("files") or []:
        m = re.fullmatch(r"cves/\d{4}/\d+xxx/(CVE-\d{4}-\d{4,})\.json", str(f.get("filename")))
        patch = f.get("patch") or ""
        if m and f.get("status") == "modified" and any(number(x) and f'"lessThan": "{x}"' not in "\n".join(line for line in patch.split("\n") if line.startswith("+")) for x in BOUND.findall(patch)):
            out.append(m[1])
    return out


def notice(p):
    """Read the commits that changed most records, next to the ones that were read for new records, and follow a few of the hints."""
    import sil_publications as B
    try:
        caps, commits, _ = B.listing(p.fetcher, p.window.start.replace(microsecond=0).isoformat(), p.window.reference.replace(microsecond=0).isoformat())      # asked before in this run, so answered from the capture
        said = {c["sha"]: len(CVE.findall(m[1])) for cap in caps if cap.status == "observed" for c in cap.json() if (m := UPDATED.search((c.get("commit") or {}).get("message") or ""))}
    except (ValueError, KeyError, TypeError, AttributeError):
        return
    read = {c["sha"] for c in B.order_of_reading(commits, p.cfg["budgets"].get("publication_reads", 0))}
    # A commit with more than a hundred changed records is a mass update, and its answer holds only the first hundred.
    more = [s for s, n in sorted(said.items(), key=lambda x: (-x[1], x[0])) if 0 < n <= MOST_IN_ONE and s not in read][:READS]
    source, hints = p.source("https://github.com/CVEProject/cvelistV5/commits", "CVE Program record (CVEProject/cvelistV5 git)", "cve-program"), []
    for sha in [*more, *(s for s in sorted(read) if said.get(s))]:
        if not p.can_act():
            break
        cap = p.fetcher.get("api.github.com", f"/repos/{B.REPO}/commits/{sha}", [("per_page", B.FILES)])
        if sha in more:
            p.finish(p.reserve(source, f"changed records:{sha}"), "no_result" if cap.status == "observed" else cap.status, [])
        try:
            hints += candidates(cap.json()) if cap.status == "observed" else []
        except (ValueError, AttributeError, TypeError):
            continue
    hints = list(dict.fromkeys(hints))
    for cve in hints[:FOLLOWED]:
        p.track(cve, "the end of an affected range moved")
        p.pending.extend({"kind": "lookup", "route": r, "target": cve, "priority": 0, "reason": "Does the version that was named as the fix still count as one?"} for r in ("cve-history", "cve", "nvd"))
        p.pending.append({"kind": "kev-entry", "target": cve, "priority": 1, "reason": "Does CISA list it as used in attacks?"})
        p.pending.append({"kind": "ghsa-for-cve", "target": cve, "priority": 1, "reason": "Does this source still name the old version?"})
    if len(hints) > FOLLOWED:
        p.negatives.append({"kind": "discovery_sample_limit", "identifier": "Changed ends of ranges", "detail": f"{len(hints)} records changed the end of an affected range; {len(hints) - FOLLOWED} were not followed"})


# ---------------------------------------------------------------- 2. read
def _versions(state, captures):
    """{record: [(date, document, capture hash, address)]} for every captured version of a CVE record, oldest first."""
    out = {}
    for o in state["observations"].values():
        address, _, rest = o["locator"].partition("#sha256=")
        if o["field"] != "state" or not o["record"].startswith("CVE-") or not ("cvelistV5" in address or "cveawg.mitre.org" in address or "www.cve.org" in address):
            continue
        digest = rest[:64]
        try:
            raw = (Path(captures) / f"{digest}.bin").read_bytes()
            doc = json.loads(raw)
        except (OSError, ValueError):
            continue
        if sha256(raw) == digest and (doc.get("cveMetadata") or {}).get("cveId") == o["record"]:
            out.setdefault(o["record"], {})[o["version_at"]] = (o["version_at"], doc, digest, address)
    return {k: [v[t] for t in sorted(v)] for k, v in out.items()}


def _rating(doc):
    for m in ((doc.get("containers") or {}).get("cna") or {}).get("metrics") or []:
        for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
            v = m.get(k) if isinstance(m, dict) else None
            if isinstance(v, dict) and v.get("baseSeverity"):
                return f"{str(v['baseSeverity']).capitalize()}{f' ({v['baseScore']})' if v.get('baseScore') is not None else ''}"
    return None


def rows(state, captures):
    """One row per record and product, with the moment at which the fix was withdrawn."""
    out = []
    for record, versions in sorted(_versions(state, captures).items()):
        newest, found = versions[-1], {}
        for a, b in zip(versions, versions[1:]):
            for product, version, _ in withdrawn(a[1], b[1]):
                # What was put right again later is no news. The newest version decides, also about the new end of the range.
                now = [status(e, version) for k, e in _entries(newest[1]).items() if (k[1] or k[2] or k[0]) == product]
                if any(s == "affected" for s, _ in now):
                    found.setdefault(product, []).append((version, next((e for s, e in now if s == "affected"), None), a, b))
        for product, hits in found.items():
            versions_ = list(dict.fromkeys(h[0] for h in hits))
            row = {"record": record, "product": product, "old": versions_, "new": next((h[1] for h in hits if h[1] and h[1] != "*"), None), "was": hits[-1][2], "now": hits[-1][3], "rating": _rating(newest[1]), "author": str((newest[1].get("cveMetadata") or {}).get("assignerShortName") or "the CVE Program")}
            out.append({**row, "key": sha256("|".join([record, product, *versions_]).encode())[:12]})
    return out


# ---------------------------------------------------------------- 3. confirm
def query(row):
    return f'"{row["record"]}" "{row["old"][0]}"' + (f' "{row["new"]}"' if row["new"] else "")


def collect(p):
    """Does a second place name the record together with both versions? One exact search each; the answer is kept."""
    for row in rows(p.ledger.read()["state"], p.dir / "captures")[:CHECKS]:
        if not p.can_act(searches=True):
            return
        cap = p.fetcher.get("api.github.com", "/search/issues", [("q", query(row)), ("per_page", 5)])
        source = p.source("https://api.github.com/search/issues", "GitHub issue search", "github-search")
        told = f"capture {cap.sha256}" if cap.status == "observed" else f"search failed, {cap.status}"
        p.finish(p.reserve(source, f"Fix check {row['key']}: {told}"), "no_result", [])


def _named(text, version):
    return re.search(rf"(?<![\w.]){re.escape(version)}(?![\w]|\.\d)", text) is not None


def _others(row, state, captures):
    """Public issues that name the record, the old version and the new one, from the captured answer. A person reads them; this only finds them."""
    for a in state["attempts"].values():
        m = CHECK.match(str(a["query"]))
        if not m or m[1] != row["key"]:
            continue
        try:
            raw = (Path(captures) / f"{m[2]}.bin").read_bytes()
            items = json.loads(raw).get("items") or [] if sha256(raw) == m[2] else []
        except (OSError, ValueError, AttributeError):
            return []
        out = []
        for it in items:
            text = f"{it.get('title') or ''}\n{it.get('body') or ''}"
            if row["record"] in text and row["new"] and any(_named(text, v) for v in row["old"]) and _named(text, row["new"]) and str(it.get("html_url") or "").startswith("https://github.com/"):
                out.append({"publisher": "/".join(it["html_url"].split("/")[3:5]), "text": clean(f"Names the record with both versions: “{it.get('title') or ''}”", 300), "url": it["html_url"], "sha256": m[2]})
        return out[:3]
    return []


# ---------------------------------------------------------------- 4. compare
def _nvd(row, state, captures):
    """What the product list of NVD says about the old version: (still the end of a range, counted as vulnerable)."""
    from .chain import _copies, _covers, _digest
    from .public import expand
    seen = _copies(state, "nvd-api", row["record"], "cpe_ranges")
    if not seen:
        return None
    o = seen[-1][1]
    try:
        ranges = [r for r in json.loads(expand(o["value"], _digest(o), "nvd-api", row["record"], "cpe_ranges", captures)) if r[5]]
    except (ValueError, TypeError, IndexError):
        return None
    ends = [v for v in row["old"] if any(r[4] == v for r in ranges)]
    covered = [v for v in row["old"] if ranges and number(v) and number(v)[1] == 3 and _covers(ranges, v)]
    place = {"publisher": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{row['record']}", "sha256": _digest(o)}
    return ("behind", {**place, "text": f"Still gives {_list(ends)} as the first version that is not affected."}) if ends else ("confirmed", {**place, "text": f"Also counts {_list(covered)} as vulnerable."}) if covered else None


LEVELS = ("Critical", "High", "Medium", "Low", "None")


def _exploited(record, state):
    """Whether CISA lists it as used in attacks: true, false, or None when its catalog was not read for this record."""
    said = sorted((o["version_at"], o["value"]) for o in state["observations"].values() if o["record"] == record and o["field"] == "listed")
    return said[-1][1] == "true" if said else None


def _list(items):
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def report(state, captures):
    """Every row as news, with its layers: what to know, why we say so, and the files behind it."""
    out = []
    for row in rows(state, captures):
        others, nvd = _others(row, state, captures), _nvd(row, state, captures)
        confirmed = others + ([nvd[1]] if nvd and nvd[0] == "confirmed" else [])
        old, many = _list(row["old"]), len(row["old"]) > 1
        final = [v for v in row["old"] if number(v)[1] == 3] or row["old"]          # few people run a preview, so the title names the releases
        step = lambda v, text: {"at": v[0], "text": text, "url": v[3], "sha256": v[2]}      # noqa: E731
        out.append({"id": "f:" + row["key"], "level": "alert" if confirmed else "news", "record": row["record"],
                    "title": clean(f"Updated {row['product']} to {' or '.join([', '.join(final[:-1]), final[-1]] if final[1:] else final)}? {'Those versions are' if final[1:] else 'It is'} still affected by {row['record']}.", 400),
                    "do": clean(f"The record now names {row['new']} as the first version without this problem. Check which version you run." if row["new"] else
                                "The record names no fixed version now. Check what the maker advises before you rely on an update.", 400),
                    "rating": clean(row["rating"], 40) if row["rating"] else None, "exploited": _exploited(row["record"], state), "author": clean(row["author"], 80),
                    "steps": [step(row["was"], f"The record gave {old} as {'ends' if many else 'the end'} of the affected range, so {'these versions' if many else 'that version'} counted as fixed."),
                              step(row["now"], f"The record counts {old} as affected" + (f", up to {row['new']}." if row["new"] else "."))],
                    "confirmed": confirmed, "behind": [nvd[1]] if nvd and nvd[0] == "behind" else []})
    # The order uses facts that others state, in this fixed turn: used in attacks according to CISA, confirmed by a second source,
    # the rating of the author, and then the newest. There is no score of our own.
    out.sort(key=lambda r: r["steps"][1]["at"], reverse=True)
    out.sort(key=lambda r: (r["exploited"] is not True, r["level"] != "alert", LEVELS.index((r["rating"] or "None").split(" ")[0]) if (r["rating"] or "None").split(" ")[0] in LEVELS else len(LEVELS)))
    return out[:MAX_ROWS]


def schema(text, arr, opt, boolean):
    """The strict shape, mirrored in src/lib/sil.schema.ts."""
    place = {"publisher": text(160), "text": text(300), "url": text(600), "sha256": text(64)}
    return arr({"id": text(20), "level": text(10), "record": text(40), "title": text(400), "do": text(400), "rating": opt(text(40)), "exploited": opt(boolean), "author": text(80),
                "steps": arr({"at": text(40), "text": text(400), "url": text(600), "sha256": text(64)}, 2), "confirmed": arr(place, 6), "behind": arr(place, 6)}, MAX_ROWS)
