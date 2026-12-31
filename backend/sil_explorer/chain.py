"""One fact, followed over the security information chain.

The yardstick is the analytical framework of SIL dossier 3 in NGBSE: a fact or instruction with a source version, followed over
the 17 functions and the hand-overs between them. For every fact that changed, this module lays out the stations that the run
saw, each with its own dated value: where it changed, who followed, where it stopped, and which station was not seen. Six
things can happen to it on the way. Propagation, persistence, recovery and amplification are read from the stations;
accumulation is a third value that is neither the former nor the new one. Loss is a separate claim and is never named here.

Everything is read from the journal and the captured files. Nothing is asked and nothing is filled in.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .conclude import SEVERITY_LEVEL, clean, en_date, low, sha256, who

MAX_CHAINS, MAX_STATIONS = 64, 32
STATES = ("changed", "followed", "stopped", "third_value", "waiting", "not_comparable", "not_seen", "names", "leaves_out")
FUNCTION = {"N05": "Registration", "N06": "Publication", "N07": "Enrichment", "N08": "Threat and severity", "N09": "Distribution and ingestion",
            "N10": "Identification and matching", "N13": "Instruction and coordination"}
LAG = timedelta(hours=72)       # the engine's own allowance for NVD (edges E4 and E5 in sil-config.json)
# Which copy takes a fact from where, and how long that may take: the engine's documented lineage edges (sil-config.json).
KEV = (("kev-feed", "CISA KEV feed (cisa.gov)", "N08", 24, "{0}"), ("kev-csv", "CISA KEV as CSV", "N08", 0, "{0}"), ("nvd-api", "NVD", "N07", 72, "cisa_{0}"))
ADVISORY = (("github-api", "GitHub advisory API", "N06", 6, "{0}"), ("osv-api", "OSV.dev", "N07", 24, "{0}"))
ROUTES = {**{("kev-git", f): (KEV, s) for f, s in (("due_date", "deadline"), ("required_action", "instruction"), ("ransomware_use", "listing"))},
          **{("advisory-db-git", f): (ADVISORY, s) for f, s in (("severity", "severity"), ("cvss_v3_vector", "severity"), ("cvss_v4_vector", "severity"), ("withdrawn_at", "listing"))},
          ("cvelist-git", "cna_cvssv3_1_vector"): ((("cve-services", "CVE Program", "N05", 1, "{0}"), ("nvd-api", "NVD", "N07", 72, "nvd_cvss31_secondary_vector")), "severity")}
NVD_FIELD = {"cisa_due_date": "cisa_action_due"}
PLACE = (("/cisagov/kev-data/", ".csv", "kev-csv"), ("/cisagov/kev-data/", "", "kev-git"), ("https://www.cisa.gov/", "", "kev-feed"), ("services.nvd.nist.gov/rest/json/cves/", "", "nvd-api"),
         ("cveawg.mitre.org", "", "cve-services"), ("/CVEProject/cvelistV5/", "", "cvelist-git"), ("api.osv.dev", "", "osv-api"), ("api.github.com/advisories", "", "github-api"),
         ("/github/advisory-database/", "", "advisory-db-git"), ("euvdservices.enisa.europa.eu/", "", "euvd"), ("/anchore/nvd-data-overrides/", "", "anchore"))
PAGE = {"nvd-api": "https://nvd.nist.gov/vuln/detail/{0}", "osv-api": "https://osv.dev/vulnerability/{0}", "github-api": "https://github.com/advisories/{0}",
        "cve-services": "https://www.cve.org/CVERecord?id={0}", "kev-feed": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"}
NUMERIC = re.compile(r"\d+(?:\.\d+){1,3}")


def _obs(state, ref):
    """The observation behind an evidence reference of the finding ("ev:" and the start of the observation ID)."""
    return next((oid for oid in state["observations"] if ref and "ev:" + oid[4:16] == ref), None)


def _when(value):
    try:
        at = datetime.fromisoformat(str(value))
        return at if at.tzinfo else None
    except ValueError:
        return None


def _day(value):
    return en_date(str(value or "")[:10])


def _digest(o):
    m = re.search(r"#sha256=([0-9a-f]{64})", o["locator"])
    return m[1] if m else ""


def gap_of(state, observations, kind):
    """The recorded gap that rests on these observations. The newest engine record wins when the basis grew."""
    want = {o for o in observations if o}
    found = [gid for gid, g in state["gaps"].items() if want and g.get("type") == kind and want <= set(g["basis"])]
    if kind == "claim_evidence":
        found = [gid for gid in found if any(state["claims"][b]["statement"].startswith("[difference]") for b in state["gaps"][gid]["basis"] if b in state["claims"])]
    return found[-1] if found else None


def channel_of(o):
    """The representation an observation was taken from, by its captured address."""
    url = o["locator"].split("#")[0]
    return next((channel for part, end, channel in PLACE if part in url and url.endswith(end)), None)


def _number(value):
    """A version of plain numbers as a comparable value, or None: other forms are not guessed at."""
    return tuple(int(x) for x in value.split(".")) + (0,) * (3 - value.count(".")) if isinstance(value, str) and NUMERIC.fullmatch(value) else None


def _stated(value):
    """(affected ranges, versions with the fix) that a CVE record states in plain numbers, each with the entry it stands in."""
    affected, fixed = set(), set()
    for _, _, _, entries in json.loads(value):
        for entry in entries:
            row = json.loads(entry)
            start, end = row.get("version"), row.get("lessThan")
            if row.get("status") == "affected" and _number(end):
                fixed.add(end)
                if _number(start):
                    affected.add((start, end))
            elif row.get("status") == "unaffected" and _number(start) and str(row.get("lessThanOrEqual", "")).endswith("*"):
                fixed.add(start)
    return affected, fixed


def _covers(ranges, version):
    """Whether the version data of NVD counts this version as vulnerable. None when a bound cannot be compared."""
    at, unsure = _number(version), False
    for criteria, start, after, last, before, vulnerable in ranges:
        if not vulnerable:
            continue
        exact = criteria.split(":")[5]
        if exact != "*":
            if exact == version:
                return True
            continue
        bounds = [(b, _number(b)) for b in (start, after, last, before)]
        if any(b is not None and n is None for b, n in bounds):
            unsure = True
            continue
        low_in, low_out, high_in, high_out = (n for _, n in bounds)
        if (low_in is None or at >= low_in) and (low_out is None or at > low_out) and (high_in is None or at <= high_in) and (high_out is None or at < high_out):
            return True
    return None if unsure else False


SAME_LIMITS = "The version limits are the same: the CVE record and NVD name the same first and last version, each in its own notation."


def same_limits(stated, listed):
    """Whether the maker's list and NVD's product list name exactly the same limits, in plain numbers and for one product each.
    Only a clear yes counts; every other form gives no."""
    try:
        (_, _, _, entries), = json.loads(stated)
        ranges = [r for r in json.loads(listed) if r[5]]
        ours, theirs = set(), set()
        for entry in entries:
            row = json.loads(entry)
            if row.get("status") != "affected":
                continue
            start, last, before = row.get("version"), row.get("lessThanOrEqual"), row.get("lessThan")
            if (last is None) == (before is None):
                return False
            ours.add((_number("0.0" if start == "0" else start), _number(last or before), last is not None))
        for criteria, start, after, last, before, _ in ranges:
            if criteria.split(":")[5] != "*" or after is not None or (last is None) == (before is None):
                return False
            theirs.add((_number(start or "0.0"), _number(last or before), last is not None))
    except (ValueError, TypeError, AttributeError, IndexError, KeyError):
        return False
    return bool(ours) and ours == theirs and all(a and b for a, b, _ in ours) and len({tuple(r[0].split(":")[3:5]) for r in ranges}) == 1


def _readable(ranges):
    """The version data of NVD in words, for one line."""
    out = []
    for criteria, start, after, last, before, vulnerable in ranges:
        if vulnerable and criteria.split(":")[5] == "*":
            out.append(" ".join(x for x in (f"from {start}" if start else f"after {after}" if after else "", f"before {before}" if before else f"up to {last}" if last else "") if x) or "every version")
    return clean("Vulnerable: " + ("; ".join(dict.fromkeys(out)) or "single versions only"), 300)


def _station(function, publisher, record, state, value, o=None, oid="", url=""):
    return {"function": function, "step": FUNCTION[function], "publisher": clean(publisher, 160), "record": record, "state": state, "value": clean(value, 300),
            "version_at": o["version_at"] if o else None, "url": url or (o["locator"].split("#")[0][:600] if o else ""), "observation": oid, "sha256": _digest(o) if o else ""}


def _show(value):
    return {"absent": "Not listed", "false": "Not listed", "true": "Listed"}.get(str(value), en_date(value))


def _same(a, b):
    level = lambda v: SEVERITY_LEVEL.get(str(v).strip().lower(), str(v).strip().lower())      # noqa: E731
    return a == b or level(a) == level(b)


def _copies(state, channel, record, field):
    """[(id, observation)] of one field at one copy, oldest version first."""
    rows = [(oid, o) for oid, o in state["observations"].items() if o["record"] == record and o["field"] == field and channel_of(o) == channel]
    return sorted(rows, key=lambda r: str(r[1]["version_at"]))


def _start(c, state, function):
    b = c["panels"][1]
    oid = _obs(state, b["evidence_ref"])
    o = state["observations"].get(oid)
    was = _show(c["panels"][0]["value"]) if c["panels"][0]["value_present"] else "not present"
    return {**_station(function, b["publisher"], c["record"], "changed", f"{_show(b['value']) if b['value_present'] else 'Not present'} (was {was})", o, oid or "", b["url"]), "version_at": b["effective_at"]}


def _judge(value, old, new, changed, now, hours):
    if new is not None and _same(value, new):
        return "followed"
    if not (changed and now and now - changed > timedelta(hours=hours)):
        return "waiting"
    return "stopped" if old is not None and _same(value, old) else "third_value"


def _copied(c, state, now, table, comparisons):
    """The stations behind one changed field: every documented copy, and public issues that carry a deadline."""
    obs, (a, b) = state["observations"], c["panels"]
    old, new = ((obs.get(_obs(state, p["evidence_ref"])) or {}).get("value") for p in (a, b))
    changed, rows, back = _when(b["effective_at"]), [], False
    for channel, name, function, hours, pattern in table:
        field = pattern.format(c["field"])
        seen = _copies(state, channel, c["record"], NVD_FIELD.get(field, field))
        if not seen:
            rows.append(_station(function, name, c["record"], "not_seen", "Not seen in this run"))
            continue
        oid, o = seen[-1]
        verdict = _judge(o["value"], old, new, changed, now, hours)
        back = back or (verdict == "followed" and any(old is not None and _same(x["value"], old) for _, x in seen[:-1]))
        rows.append(_station(function, name, c["record"], verdict, _show(o["value"]), o, oid, PAGE.get(channel, "").format(c["record"])))
    if c["field"] == "due_date":
        for m in comparisons:
            if m["kind"] != "mention" or m["record"] != c["record"] or m["field"] != "due_date" or m["analysis"].get("new_value") != new:
                continue
            p, is_open = m["panels"][1], m["analysis"].get("issue_state") == "open"
            oid = _obs(state, p["evidence_ref"]) or ""
            verdict = {"new_value_shown": "followed", "both_values_shown": "followed"}.get(m["result"]) or (
                "not_comparable" if m["result"] != "earlier_value_shown" or not is_open else "stopped" if now and changed and now - changed > LAG else "waiting")
            told = {"earlier_value_shown": "Shows only " + en_date(old or "") + ("" if is_open else "; the issue is closed"), "value_not_found": "Neither date in the text"}.get(m["result"], "Shows " + en_date(new or ""))
            rows.append(_station("N09", p["publisher"], c["record"], verdict, told, obs.get(oid), oid, p["url"]))
    return rows, back


GONE = re.compile(r"\b(?:removed|delisted|withdr[ae]wn?|retracted|taken off|no longer (?:listed|on|in))\b", re.I)


def _withdrawn_deadline(c, state, captures, now, changed):
    """Public issues that still give the deadline of a listing CISA withdrew. The text is read again from the captured file."""
    obs, record = state["observations"], c["record"]
    due = next((o["value"] for _, o in _copies(state, "kev-git", record, "due_date") if o["version_at"] == c["panels"][0]["effective_at"]), None)
    rows = []
    for oid, o in sorted(obs.items()):
        if not due or o["record"] != record or not (m := re.fullmatch(r"issue_state:([^#]+/[^#]+)#(\d+)", o["field"])):
            continue
        try:
            raw = (Path(captures) / f"{_digest(o)}.bin").read_bytes()
            doc = json.loads(raw)
            text = f"{doc.get('title') or ''}\n{doc.get('body') or ''}"
        except (OSError, ValueError, AttributeError):
            continue
        if sha256(raw) != _digest(o) or not re.search(rf"(?<![\d-]){re.escape(due)}(?![\d-])", text):
            continue
        told = f"Gives the withdrawn due date {en_date(due)}"
        if o["value"] != "open" or GONE.search(text):
            verdict, told = "not_comparable", told + ("; the issue is closed" if o["value"] != "open" else "; the text also speaks of a removal")
        else:
            verdict = "stopped" if now and changed and now - changed > LAG else "waiting"
        rows.append(_station("N09", f"{m[1]} (GitHub issue #{m[2]})", record, verdict, told, o, oid, f"https://github.com/{m[1]}/issues/{m[2]}"))
    return rows


def _removed(c, state, captures, now):
    """A record that left the CISA list: do NVD and public issues still carry the listing?"""
    changed = _when(c["panels"][1]["effective_at"])
    issues = _withdrawn_deadline(c, state, captures, now, changed)
    seen = _copies(state, "nvd-api", c["record"], "vuln_status")
    if not seen:
        return [_station("N07", "NVD", c["record"], "not_seen", "Not seen in this run"), *issues]
    latest = seen[-1][1]
    kept = [(oid, o) for oid, o in _copies(state, "nvd-api", c["record"], "cisa_exploit_add") if o["version_at"] == latest["version_at"]]
    oid, o = kept[-1] if kept else seen[-1]
    verdict = "followed" if not kept else "stopped" if changed and now and now - changed > LAG else "waiting"
    return [_station("N07", "NVD", c["record"], verdict, "Listed since " + _day(o["value"]) if kept else "Not listed", o, oid, PAGE["nvd-api"].format(c["record"])), *issues]


def _scanner(state, record, read, change, changed, now):
    """The version data that Grype gets for this record, when it was asked. The file names the version of the CVE record it was built
    from: one from before the change cannot hold it, whatever the date of today. Returns (stations, what an old file means)."""
    from . import receivers
    seen = _copies(state, receivers.SCANNER, record, "scanner_ranges")
    if not seen:
        return [], None
    oid, o = seen[-1]
    (added, fixes, former), page = change, f"https://github.com/{receivers.SCANNER_REPO}/blob/main/data/{record.split('-')[1]}/{record}.json"
    station = lambda verdict, text: [_station("N10", receivers.SCANNER_NAME, record, verdict, text, o, oid, page)]      # noqa: E731
    try:
        ranges = json.loads(read(oid, receivers.SCANNER))
        ends = {r[4] for r in ranges if r[5] and r[4]}
    except (ValueError, TypeError, IndexError):
        return station("not_comparable", "The file could not be compared"), None
    built, told = _when(o["version_at"]), f"Built from the CVE record of {_day(o['version_at'])}. {_readable(ranges)}"
    if {b for _, b in added} | fixes <= ends:
        return station("followed", told), None
    if not built or not changed or built >= changed:
        return station("third_value", told), None
    if not now or now - changed <= LAG:
        return station("waiting", told), None
    # A former limit can be a version that the maker now calls affected, and a version with the fix can still fall inside the old range.
    line = lambda v: _number(v)[:2]      # noqa: E731
    passed = sorted((e for e in ends & former if any(line(e) == line(v) and _number(e) < _number(v) for v in {b for _, b in added} | fixes)), key=_number)
    flagged = sorted((v for v in fixes if _covers(ranges, v)), key=_number)
    means = [f"takes {', '.join(passed[:3])} for repaired"] if passed else [f"counts {', '.join(flagged[:3])} as vulnerable"] if flagged else []
    return station("stopped", told), f"The version data for Grype still {means[0]}." if means else None


def _versions(c, state, captures, now):
    """Affected versions: the CVE record, NVD's copy of it, and NVD's own product list. Two steps inside one publisher."""
    from .public import expand
    old, new = (_obs(state, p["evidence_ref"]) for p in c["panels"])
    record, obs = c["record"], state["observations"]
    nvd, live = _copies(state, "nvd-api", record, "cpe_ranges"), _copies(state, "cve-services", record, "cna_affected")
    if not old or not new:
        return None

    def read(oid, channel):
        o = obs[oid]
        return expand(o["value"], _digest(o), channel, record, o["field"], captures)
    try:
        before, after = _stated(read(old, "cvelist-git")), _stated(read(new, "cvelist-git"))
        if live:        # what the record dropped again is no change any more
            now_stated = _stated(read(live[-1][0], "cve-services"))
            after = (after[0] & now_stated[0], after[1] & now_stated[1])
        added, fixes = after[0] - before[0], after[1] - before[1]
        named = sorted({re.sub(r"[()]", " ", str(row[1])).strip() for row in json.loads(read(new, "cvelist-git")) if row[1]})
        ranges = json.loads(read(nvd[-1][0], "nvd-api")) if nvd else []
    except (ValueError, TypeError, AttributeError, IndexError):
        return None
    if not added and not fixes:
        return None
    changed, page = _when(c["panels"][1]["effective_at"]), PAGE["nvd-api"].format(record)
    ordered = sorted(added, key=lambda r: _number(r[0]))
    told = "; ".join([f"affected from {a} and before {b}" if a != b else f"a range that starts and ends at {a}, so it holds no version" for a, b in ordered] + [f"fixed in {v}" for v in sorted(fixes - {b for _, b in added}, key=_number)])
    # A number says little to a reader, so the product stands next to it.
    out = {"told": told, "of": f" ({clean(named[0], 40)}{f' and {len(named) - 1} more' if named[1:] else ''})" if named else "", "terms": [ordered[0][1] if ordered else sorted(fixes, key=_number)[0], "NVD"], "stations": []}
    scanner, held = _scanner(state, record, read, (added, fixes, before[1] - after[1]), changed, now)
    if not nvd:
        out["stations"] += [_station("N09", "NVD, copy of the CVE record", record, "not_seen", "Not seen in this run"), *scanner]
        out["note"] = held
        return out
    oid, o = nvd[-1]
    events = [(i, x) for i, x in obs.items() if x["record"] == record and x["field"].startswith("nvd_change:")]
    later = [(i, x) for i, x in events if (at := _when(x["version_at"])) and changed and at >= changed]
    taken = next(((i, x) for i, x in sorted(later, key=lambda r: str(r[1]["version_at"])) if "Affected" in x["value"]), None)
    marks = {v for pair in added for v in pair} | fixes
    try:                # NVD repeats the maker's own list in its record; its text is read again from the captured file
        doc = json.loads((Path(captures) / f"{_digest(o)}.bin").read_bytes())
        copy = json.dumps(next(r["cve"].get("affected") for r in doc["vulnerabilities"] if r["cve"]["id"] == record))
        shows = all(f'"{m}"' in copy for m in marks)
    except (OSError, ValueError, KeyError, TypeError, StopIteration):
        shows = False
    intake = "followed" if shows or taken else "waiting" if not (changed and now and now - changed > LAG) else "stopped"
    where = taken if taken else (oid, o)
    out["stations"].append(_station("N09", "NVD, copy of the CVE record", record, intake,
                                    f"Took the change in on {_day(taken[1]['version_at'])}" if taken else "Shows the new versions" if shows else "Does not show the new versions", where[1], where[0], page))
    products = {tuple(r[0].split(":")[3:5]) for r in ranges}
    missed = [r for r in ordered if _covers(ranges, r[0]) is False]
    flagged = sorted((v for v in fixes if _covers(ranges, v)), key=_number)
    if not ranges:
        verdict, text = "not_comparable", "No product list yet: NVD has not analysed this record"
    elif len(products) != 1:
        verdict, text = "not_comparable", "Several products; they cannot be told apart"
    elif not missed and not flagged:
        verdict, text = "followed", _readable(ranges)
    elif not (changed and now and now - changed > LAG):
        verdict, text = "waiting", _readable(ranges)
    elif any("CPE" in x["value"] for _, x in later):
        verdict, text = "third_value", _readable(ranges)
    else:
        verdict, text = "stopped", _readable(ranges)
    out["stations"].append(_station("N07", "NVD, its own product list (CPE)", record, verdict, text, o, oid, page))
    out["stations"] += scanner
    out["note"] = held
    if verdict in {"stopped", "third_value"}:
        whole, kept = [r for r in missed if r[0] != r[1]], sorted({r[4] for r in ranges if r[5] and r[4]} & (before[1] - after[1]), key=_number)
        out["effect"] = ("leaves out " + ", ".join(f"{a} up to {b}" for a, b in whole[:3]) if whole else f"still ends at {', '.join(kept[:3])}" if missed and kept else "does not show it" if missed else "still counts " + ", ".join(flagged[:3]) + " as vulnerable")
    return out


def _unreviewed(c, state, captures):
    """GitHub's own mark in the captured advisory: nobody there has reviewed it. Such a record is filled from NVD, by a program."""
    ref = c["panels"][1]["evidence_ref"]
    o = state["observations"].get(_obs(state, ref))
    try:
        return json.loads((Path(captures) / f"{_digest(o)}.bin").read_bytes())["database_specific"]["github_reviewed"] is False
    except (OSError, ValueError, KeyError, TypeError):
        return False


def _elsewhere(c, state, captures):
    """(other sources that were read and list the same reference, whether one of them had it before the CVE record).
    This tests the other explanation: that both records took it from a third place."""
    from .public import PUBLISHER, expand

    def read(name, at):
        nonlocal earlier
        when, first = _when(at), _when(o["version_at"])
        seen.append(name)
        if when and first and when < first:
            earlier = name
    o, wanted, seen, earlier = c["origin"], set(c["origin"]["added"]), [], None
    for x in state["observations"].values():
        channel = channel_of(x) if x["field"] == "references" else None
        if channel is None or channel in {"cvelist-git", "cve-services", "advisory-db-git", "github-api"} or x["record"] not in {o["record"], c["record"]}:
            continue
        try:
            links = {str(r).split(" ", 1)[-1] for r in json.loads(expand(x["value"], _digest(x), channel, x["record"], "references", captures))}
        except (ValueError, TypeError):
            continue
        if not wanted & links:
            continue
        read(PUBLISHER.get(channel, channel), x["version_at"])
    # NVD's record gives no date for a reference; its change log does.
    for digest in sorted({_digest(x) for x in state["observations"].values() if x["record"] == o["record"] and x["field"].startswith("nvd_change:")}):
        try:
            raw = (Path(captures) / f"{digest}.bin").read_bytes()
            if sha256(raw) != digest:
                continue
            rows = json.loads(raw)["cveChanges"]
            added = [r["change"]["created"] for r in rows if r["change"].get("cveId") == o["record"]
                     and any(d.get("type") == "Reference" and set(str(d.get("newValue") or "").split()) & wanted
                             for d in r["change"].get("details") or [])]
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            continue
        for at in added:
            read("NVD", at if re.search(r"(?:Z|[+-]\d\d:\d\d)$", str(at)) else f"{at}+00:00")          # NVD documents its times as UTC
    return sorted(set(seen)), earlier


def _third_party(c, state, captures):
    """An advisory gained a reference that stood in the CVE record first: who put it there?"""
    o, obs = c["origin"], state["observations"]
    seen = {x["field"]: oid for oid, x in obs.items() if x["record"] == o["record"] and x["version_at"] == o["version_at"] and _digest(x) == o["captures"][1]}
    first = seen.get("adp_containers") or seen.get("cna_updated_at") or seen.get("assigner")
    if first is None or "assigner" not in seen:
        return None
    maker = str(obs[seen["assigner"]]["value"])
    others = [n for n in o["containers"] if n.lower() != maker.lower()]
    by, links = ", ".join(others or o["containers"]) or "an unknown party", ", ".join(o["added"])
    b = c["panels"][1]
    oid = _obs(state, b["evidence_ref"]) or ""
    seen, earlier = _elsewhere(c, state, captures)
    ordinary = ("This is the ordinary route: the maker of the CVE record added it there itself." if not others or len(others) != len(o["containers"]) else
                "This is the ordinary route: GitHub has not reviewed this advisory, and a program fills such a record from NVD." if _unreviewed(c, state, captures) else
                f"A third place had it first: {earlier} already showed this reference before the CVE record did." if earlier else None)
    return {"by": by, "ordinary": ordinary, "seen": seen, "stations": [
        _station("N07" if others else "N05", f"{by}, in the CVE record", o["record"], "changed", "Added " + links, obs[first], first, o["url"]),
        {**_station("N06", b["publisher"], c["record"], "followed", "Added " + links, obs.get(oid), oid, b["url"]), "version_at": b["effective_at"]}]}


def _names(stations, state):
    rows = [s for s in stations if s["state"] == state]
    issues = sum("(GitHub issue" in s["publisher"] for s in rows)
    names = list(dict.fromkeys(s["publisher"] for s in rows if "(GitHub issue" not in s["publisher"]))
    names += [f"{issues} public {'issue' if issues == 1 else 'issues'}"] if issues else []
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1] if names else ""


def _phenomena(stations, back, returned):
    count = lambda s: sum(x["state"] == s for x in stations)      # noqa: E731
    return [name for name, holds in (("propagation", count("followed")), ("persistence", count("stopped")), ("amplification", count("stopped") > 1),
                                     ("accumulation", count("third_value")), ("recovery", back), ("return", returned)) if holds]


def build(state, comparisons, captures, reference):
    """Keep the observed sequence. Judge the current copies against the latest change only."""
    now, out = _when(reference), []
    histories = {}
    for c in comparisons:
        if c["kind"] == "revision":
            key = (c["record"], c["panels"][1]["channel"], c["field"])
            histories.setdefault(key, []).append(c)
    for (record, channel, field), changes in sorted(histories.items()):
        changes.sort(key=lambda x: (_when(x["panels"][1]["effective_at"]) or datetime.min.replace(tzinfo=timezone.utc), x["id"]))
        c = changes[-1]
        a, b = c["panels"]
        pair = [_obs(state, p["evidence_ref"]) for p in (a, b)]
        base = {"record": record, "label": c["field_label"], "gap": gap_of(state, pair, "temporal_change"), "comparison_ids": [x["id"] for x in changes], "ordinary": None, "party": None, "effect": None}
        day, returned, back, note = _day(b["effective_at"]), False, False, None
        if "origin" in c and (found := _third_party(c, state, captures)):
            stations = found["stations"]
            out.append({**base, "subject": "origin", "stations": stations, "party": found["by"], "phenomena": ["propagation"], "terms": [record, c["origin"]["added"][0]],
                        "ordinary": found["ordinary"], "seen": found["seen"],
                        "title": f"{found['by']} added a reference to the CVE record of {c['origin']['record']} on {_day(c['origin']['version_at'])}. The advisory {record} showed the same one later."})
            continue
        if channel == "kev-git" and field == "listed" and b["value"] == "false":
            subject, table, stations, terms = "listing", None, _removed(c, state, captures, now), ["removed", "KEV"]
            head = f"CISA took {record} off its list of exploited vulnerabilities on {day}."
        elif channel == "cvelist-git" and field == "cna_affected":
            found = _versions(c, state, captures, now)
            if found is None:
                if len(changes) > 1:
                    out.append({**base, "subject": "versions", "terms": [None, None],
                                "stations": [_start(c, state, "N05")], "phenomena": [],
                                "ordinary": "The latest version change cannot be compared with the copies.",
                                "title": f"The CVE record of {record} changed its affected versions {len(changes)} times in the revisions read."})
                continue
            subject, stations, terms, base["effect"] = "versions", found["stations"], found["terms"], found.get("effect")
            note = found.get("note")
            head = f"The CVE record of {record}{found['of']} changed its versions on {day}: {found['told']}."
        elif (channel, field) in ROUTES:
            table, subject = ROUTES[channel, field]
            stations, back = _copied(c, state, now, table, comparisons)
            terms = [a["value"] if a["value_present"] else None, b["value"] if b["value_present"] else None]
            head = f"{who(b)} changed the {low(c['field_label'])} of {record} from “{clean(_show(a['value']), 60)}” to “{clean(_show(b['value']), 60)}” on {day}."
            earlier = [o for _, o in _copies(state, channel, record, field) if str(o["version_at"]) < str(a["effective_at"])]
            returned = b["value_present"] and any(o["value"] == state["observations"].get(pair[1], {}).get("value") for o in earlier)
        else:
            continue
        function = {"kev-git": "N08", "cvelist-git": "N05"}.get(channel, "N06")
        start = _start(c, state, function)
        if subject == "versions":
            start["value"] = clean(found["told"][:1].upper() + found["told"][1:], 300)
        stations = [start, *stations][:MAX_STATIONS]
        reached, held = _names(stations, "followed"), _names([{**s, "state": "held"} if s["state"] in {"stopped", "third_value"} else s for s in stations], "held")
        tail = (f" It reached {reached}." if reached else "") + (f" It did not reach {held}" + (f", which {base['effect']}." if base["effect"] else ".") if held else "") + (f" {note}" if note else "")
        if note and len(head + tail) > 400:           # the versions stand in the first station too; what the old data means stands only here
            head = f"The CVE record of {record}{found['of']} changed its versions on {day}."
        out.append({**base, "subject": subject, "stations": stations, "terms": terms, "phenomena": _phenomena(stations, back, returned),
                    "title": clean(head + (" That is the value it had before an earlier change." if returned else "") + tail, 400)})
    for x in out:
        ends = [s["publisher"] + s["state"] for s in x["stations"]]
        x["key"] = sha256("|".join([x["record"], x["subject"], x["label"], x["stations"][0]["value"], *ends]).encode())[:12]
    return out
