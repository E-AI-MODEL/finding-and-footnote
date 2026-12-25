"""What a run found out, told from start to end in fixed sentences that are filled with recorded values.

A story exists only when the values hold one: a record that says something else about its versions than before, a copy that leaves
out what the author says next to the score, or a new record that arrived at others. What a list of versions says is read by NGBSE
(sil_meaning.py), by the rules of the CVE Record Format, and NGBSE's own check reads it again from the captured files.

No model writes here and nothing is guessed. A story names no loss, no harm and no cause. Meaning is not weight: the order below
says what kind of statement changed, never how bad it is.
"""
from __future__ import annotations

import re
from datetime import datetime

from .chain import _copies, _digest
from .conclude import clean, en_date, sha256

MAX_STORIES, MAX_STEPS = 24, 16
AUTHOR = ("cve-program",)
# The kind of statement that changed, the most far-reaching first. No score: the first one that holds gives the title.
ORDER = ("no_version", "turned", "versions", "fix", "products", "context", "arrival")


def _list(items, most=4):
    items = list(dict.fromkeys(items))
    if len(items) > most:
        return ", ".join(items[:most - 1]) + f" and {len(items) - most + 1} more"
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1] if items else ""


def moment(value):
    """24 December 2026, 23:45 UTC."""
    at = datetime.fromisoformat(str(value))
    return f"{en_date(at.date().isoformat())}, {at:%H:%M} UTC"


def day(value):
    return en_date(str(value)[:10])


def lasted(a, b):
    minutes = round((datetime.fromisoformat(b) - datetime.fromisoformat(a)).total_seconds() / 60)
    if minutes < 120:
        return f"{minutes} minute{'' if minutes == 1 else 's'}"
    return f"{minutes // 60} hours" if minutes < 48 * 60 else f"{minutes // 1440} days"


def _versions(statement):
    return [v for _, listed in statement for v in listed]


def _step(s, first):
    """What one version of the record said differently, in sentences."""
    by, out = {}, []
    for c in s["changes"]:
        by.setdefault(c["kind"], []).append(c)
    if s["state"] != s["was"] and (first or s["was"]) and (s["state"] or "").upper() in {"REJECTED", "PUBLISHED"}:
        out.append("The record was rejected." if s["state"].upper() == "REJECTED" else "The record was published." if s["was"] is None else "The record was published after all.")
    if first:
        said = s["says"]
        if said:
            out.append(f"It named {_list([p['name'] for p in said])}: {_say(said)}.")
        return " ".join(out)
    names = lambda kind: [c["name"] for c in by.get(kind, [])]      # noqa: E731
    if rows := by.get("added"):
        out.append(f"New in the list: {_list(names('added'))}. {_say([{'says': c['after']} for c in rows])[:1].upper()}{_say([{'says': c['after']} for c in rows])[1:]}.")
    if "removed" in by:
        out.append(f"No longer in the list: {_list(names('removed'))}.")
    if "now_not_affected" in by:
        out.append(f"{_list(names('now_not_affected'))} went from affected to not affected.")
    if "now_affected" in by:
        out.append(f"{_list(names('now_affected'))} went from not affected to affected.")
    if rows := by.get("versions_gone"):
        gone = [v for c in rows for v in _versions(c["before"])]
        out.append(f"The {'listed version' if len(gone) == 1 else f'{len(gone)} listed versions'} ({_list(gone, 6)}) disappeared. From then on every version of {_list(names('versions_gone'))} counted as affected.")
    if rows := by.get("fix_named"):
        rest = any(says == "all" for c in rows for says, _ in c["after"])
        out.append(f"For {len(rows)} package{'' if len(rows) == 1 else 's'} a fixed version was named" + (", next to entries that still counted every version." if rest else "."))
    if rows := by.get("fix_everywhere"):
        out.append(f"Every affected package now has a fixed version: {sum(len(c['after']) for c in rows)} in total, for {len(rows)} package{'' if len(rows) == 1 else 's'}.")
    if "fix_gone" in by:
        out.append(f"The fixed version of {_list(names('fix_gone'))} disappeared.")
    for before, after, same in _alike(by.get("other_versions", [])):
        out.append(f"{_list(same)}: {_list(before, 6) or 'no version'} became {_list(after, 8) or 'no version'}.")
    if "unclear" in by:
        out.append(f"The list for {_list(names('unclear'))} changed in a way that cannot be read with certainty.")
    if set(by) == {"renamed"}:
        out.append(f"{_list(names('renamed'))} got another name or place in the list; the statement stayed the same.")
    return " ".join(out)


def _alike(rows):
    """Packages with the same change, told once."""
    out = {}
    for c in rows:
        out.setdefault((tuple(_versions(c["before"])), tuple(_versions(c["after"]))), []).append(c["name"])
    return [(a, b, names) for (a, b), names in out.items()]


def _say(packages):
    """The statement about these packages. With several statements, each one says for how many packages it holds."""
    from sil_meaning import SAYS
    told = {}
    for p in packages:
        for says, versions in p["says"]:
            told.setdefault(says, []).append(versions)
    write = lambda k, v: SAYS[k] + (f" ({_list([x for y in v for x in y], 6)})" if any(v) else "")      # noqa: E731
    return write(*next(iter(told.items()))) if len(told) == 1 else "; ".join(f"for {len(v)}, {write(k, v)}" for k, v in told.items())


def _kind(row):
    kinds = {c["kind"] for s in row["steps"][1:] for c in s["changes"]}
    # A record that is only published has no earlier statement about versions, so its first list is no change.
    if row["without_version"]:
        return "no_version"
    return ("turned" if kinds & {"now_not_affected", "now_affected"} else "versions" if kinds & {"other_versions", "versions_gone", "fix_gone"} else
            "fix" if kinds & {"fix_named", "fix_everywhere"} else "products" if kinds & {"added", "removed"} and row["steps"][0]["packages"] else None)


def _title(kind, row):
    record, changes = row["record"], [c for s in row["steps"][1:] for c in s["changes"]]
    if kind == "no_version":
        start, end = max(row["without_version"], key=lambda p: (p[1] is None, p[1] and datetime.fromisoformat(p[1]) - datetime.fromisoformat(p[0])))
        least = "at least " if start == row["steps"][0]["at"] else ""        # it can have started before the first version that was read
        return (f"For {least}{lasted(start, end)}, the CVE record of {record} said that packages are affected without naming the versions." if end else
                f"The CVE record of {record} says that packages are affected without naming the versions, since {least}{day(start)}.")
    if kind == "turned":
        c = next(c for c in changes if c["kind"] in {"now_not_affected", "now_affected"})
        return f"The CVE record of {record} turned {c['name']} around, from {'affected to not affected' if c['kind'] == 'now_not_affected' else 'not affected to affected'}."
    if kind == "versions":
        c = next(c for c in changes if c["kind"] in {"other_versions", "versions_gone", "fix_gone"})
        before, after = _versions(c["before"]), _versions(c["after"])
        return f"The CVE record of {record} replaced its affected versions: {_list(before, 4) or 'none'} became {_list(after, 4) or 'every version'}."
    if kind == "fix":
        return f"The CVE record of {record} now names a fixed version."
    return f"The CVE record of {record} changed which products it names."


def _means(kind, row):
    """What the statement means for someone who reads the record. Only what follows from the rules of the format."""
    out, changes = [], [(s["at"], c) for s in row["steps"][1:] for c in s["changes"]]
    if kind == "no_version":
        out.append("In a CVE record, a version that is not listed has the default status. Here that default said “affected”, so every version counted. A program that only looks for versions listed as affected found none for those packages.")
    if turned := [(at, c) for at, c in changes if c["kind"] in {"now_not_affected", "now_affected"}]:
        at, c = turned[-1]
        out.append(f"A copy of the record from before {day(at)} says the opposite about {c['name']} of what the record says now.")
    if other := [(at, c) for at, c in changes if c["kind"] == "other_versions"]:
        at, c = other[-1]
        gone = [v for v in _versions(c["before"]) if v not in _versions(c["after"])]
        if gone:
            open_end = all(says == "listed_open" for says, _ in c["after"])
            out.append(f"A check on {_list(gone, 6)} gives another answer than before {moment(at)}." + (" The record says nothing about those versions any more: neither affected nor safe." if open_end else ""))
    return " ".join(out)


def _latest(state, channel, record, field):
    rows = _copies(state, channel, record, field)
    return rows[-1] if rows else (None, None)


def _elsewhere(row, state, read):
    """What the other sources that were read show about the versions, each from its newest recorded value."""
    record, last, out = row["record"], row["steps"][-1], []
    fixed = list(dict.fromkeys(v.replace(" and later", "") for p in last["says"] for says, listed in p["says"] if says == "fixed_from" for v in listed))
    oid, ranges = _latest(state, "nvd-api", record, "cpe_ranges")
    status = _latest(state, "nvd-api", record, "vuln_status")[1]
    if ranges is not None:
        told = "No product list of its own yet" if read(oid) == "[]" else "Has a product list of its own"
        out.append(_place("NVD", told + (f" (status: {status['value']})." if status else "."), ranges, oid))
    for publisher in ("EUVD", "Red Hat"):
        found = [(i, o) for i, o in state["observations"].items() if o["record"] == record and o["field"] == "vendor_affected" and state["sources"][o["source_id"]]["publisher"].startswith(publisher)]
        if found and fixed:
            i, o = found[-1]
            text = read(i)
            shown = sum(bool(re.search(rf"(?<![\w.]){re.escape(v)}(?![\w.])", text)) for v in fixed)
            out.append(_place(publisher, f"Shows {shown} of the {len(fixed)} fixed versions that the CVE record names.", o, i))
    return out


def _place(publisher, text, o, oid):
    return {"publisher": publisher, "text": clean(text, 300), "url": o["locator"].split("#")[0][:600], "observation": oid, "sha256": _digest(o)}


def _open(kind, row, places):
    out = []
    if kind == "no_version":
        start, end = row["without_version"][-1]
        out.append({"question": f"What did tools that read the record {f'between {day(start)} and {day(end)}' if end else f'since {day(start)}'} report about these packages?",
                    "how": "Compare the results or the database of a scanner from that time with this record. Public sources do not show this."})
    if any(p["publisher"] == "NVD" and p["text"].startswith("No product") for p in places):
        out.append({"question": "Will the product list of NVD name the same versions?", "how": "Read the NVD record again after its analysis and compare."})
    if short := [p for p in places if p["publisher"] != "NVD" and (m := p["text"].split(" "))[1].isdigit() and int(m[1]) < int(m[4])]:
        out.append({"question": f"Does {_list([p['publisher'] for p in short])} still take over the other fixed versions?", "how": "Read that source again in a few days; it can be waiting for its next update."})
    out.append({"question": "Why was the record changed?", "how": "The record gives no reason. The author can say."})
    return out


def _of_versions(row, state, read):
    kind = _kind(row)
    if kind is None:
        return None
    steps = [{"at": s["at"], "text": clean(text, 600), "url": s["url"] or "", "sha256": s["capture"]} for i, s in enumerate(row["steps"]) if (text := _step(s, i == 0))][-MAX_STEPS:]
    places = _elsewhere(row, state, read)
    return {"kind": kind, "record": row["record"], "title": _title(kind, row), "means": _means(kind, row), "steps": steps, "places": places, "open": _open(kind, row, places),
            "checked": [f"{row['versions_read']} dated versions of the record were read.", "Another order, name or notation of the same statement was not counted as a change."]}


def _of_context(row, state):
    """A copy that shows the score and leaves out what the author says about how things stand."""
    own, copies = row["basis"][0], row["basis"][1:]
    obs = state["observations"]
    return {"kind": "context", "record": row["record"], "title": f"NVD's copy of {row['record']} leaves out {row['told']}.",
            "means": "The author wrote this next to the base score, in the same line. The base score itself is the same, so the severity does not differ. Someone who only reads the copy does not see it there.",
            "steps": [], "places": [_place("CVE record", f"The author's line: {obs[own]['value']}", obs[own], own), *(_place("NVD", f"Shows: {obs[c]['value']}", obs[c], c) for c in copies)],
            "checked": ["The base metrics of both lines were compared one by one and are equal."],
            "open": [{"question": "Does the copy say the same in another place, such as a link to the fix?", "how": "Open the page of NVD and look for the fix or the maker's advisory."}]}


def _of_arrival(cve, state):
    """When a new record reached others, and whether they show the same severity."""
    from .audit import cvss_base
    obs = state["observations"]
    first = _latest(state, "cve-services", cve, "published_at")
    ghsa = next((o["record"] for o in obs.values() if o["field"] == "cve_id" and o["value"] == cve and o["record"].startswith("GHSA-")), None)
    at = {"NVD": _latest(state, "nvd-api", cve, "published_at"), "GitHub": next((r for c in ("advisory-db-git", "github-api") if ghsa and (r := _latest(state, c, ghsa, "published_at"))[0]), (None, None))}
    if not first[0] or not any(o for _, o in at.values()):
        return None
    start = datetime.fromisoformat(first[1]["value"])
    reached = sorted((datetime.fromisoformat(o["value"]), name, i, o) for name, (i, o) in at.items() if o and o["value"] and datetime.fromisoformat(o["value"]) >= start)
    if not reached:
        return None
    said = {name: cvss_base(o["value"]) for name, (_, o) in (("CVE record", _latest(state, "cve-services", cve, "cna_cvssv3_1_vector")), ("NVD", _latest(state, "nvd-api", cve, "nvd_cvss31_secondary_vector")),
                                                             ("GitHub", _latest(state, "advisory-db-git", ghsa, "cvss_v3_vector"))) if o}
    known = [v for v in said.values() if v]
    same = len(known) > 1 and all(v == known[0] for v in known)
    title = f"{cve} reached " + _list([f"{name} after {lasted(start.isoformat(), when.isoformat())}" for when, name, _, _ in reached]) + "."
    return {"kind": "arrival", "record": cve, "title": title, "means": f"{_list([k for k, v in said.items() if v])} show the same base severity." if same else "",
            "steps": [], "places": [_place("CVE record", f"Published {moment(first[1]['value'])}.", first[1], first[0]), *(_place(name, f"Published {moment(when.isoformat())}.", o, i) for when, name, i, o in reached)],
            "checked": ["The times are the ones that each source gives itself."], "open": []}


def tell(meaning, state, read, fresh=()):
    """Every story in the values of a run. `read` gives the full text of an observation; `fresh` are the new records that were followed."""
    from .inquiry import severity_context
    rows = [s for row in meaning or [] if (s := _of_versions(row, state, read))]
    rows += [_of_context(row, state) for row in severity_context(state["observations"])]
    rows += [s for cve in fresh if (s := _of_arrival(cve, state))]
    rows.sort(key=lambda s: (ORDER.index(s["kind"]), s["record"]))
    return [{"id": "s:" + sha256("|".join([s["kind"], s["record"], s["title"]]).encode())[:12], **s, "title": clean(s["title"], 400), "means": clean(s["means"], 900)} for s in rows[:MAX_STORIES]]


def of_run(result, state, captures):
    """The stories of a finished run, from its verified result, its journal and its captured files."""
    from .chain import channel_of
    from .public import expand
    obs = state["observations"]

    def read(oid):
        o = obs[oid]
        channel = next((c for c in ("euvd", "redhat") if state["sources"][o["source_id"]]["publisher"].lower().replace(" ", "") == c), None) or channel_of(o)
        return expand(o["value"], _digest(o), channel, o["record"], o["field"], captures)
    pub = result.get("publications") or {}
    fresh = [p["lead"] for p in pub.get("publications", []) if p["id"] in pub.get("followed", [])]
    return tell(result.get("meaning"), state, read, fresh)


def used(stories, state):
    """The observations a story rests on, so that they stand in the evidence of the result."""
    out = {p["observation"] for s in stories for p in s["places"]}
    shas = {step["sha256"] for s in stories for step in s["steps"]}
    return out | {i for i, o in state["observations"].items() if o["field"] in {"cna_affected", "cna_default_status", "state"} and _digest(o) in shas}


def schema(text, arr):
    """The strict shape, mirrored in src/lib/sil.schema.ts."""
    return arr({"id": text(20), "kind": text(20), "record": text(40), "title": text(400), "means": text(900),
                "steps": arr({"at": text(40), "text": text(600), "url": text(600), "sha256": text(64)}, MAX_STEPS),
                "places": arr({"publisher": text(160), "text": text(300), "url": text(600), "observation": text(40), "sha256": text(64)}, 12),
                "checked": arr(text(300), 6), "open": arr({"question": text(400), "how": text(400)}, 6)}, MAX_STORIES)
