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


# A range that starts and ends at the same version, as the Chrome records have it. The format gives such a range no version at all.
HOLLOW = re.compile(r"\bfrom (\S+) and before \1(?![\w]|\.\d)")


def _versions(statement):
    return [HOLLOW.sub(r"before \1", v) for _, listed in statement for v in listed]


def _swap(before, after, most=6):
    """What a changed list of versions comes down to. The part that stayed is counted, not written out: two long lists with the same beginning
    looked as if nothing had changed."""
    gone, came, same = [v for v in before if v not in after], [v for v in after if v not in before], len([v for v in before if v in after])
    told = (f"{_list(gone, most)} became {_list(came, most)}" if gone and came else f"{_list(gone, most)} went away" if gone else f"{_list(came, most)} came in" if came else "the same versions in another form")
    return told + (f"; {same} {'line' if same == 1 else 'lines'} stayed the same" if same else "")


def _hollow(row):
    """A sentence for a record whose newest list holds such a range."""
    at = next((m[1] for p in row["steps"][-1]["says"] for _, listed in p["says"] for v in listed if (m := HOLLOW.search(v))), None)
    return f" The list writes this as a range that starts and ends at {at}. Read to the letter that holds no version, so a program that only reads the list finds nothing." if at else ""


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
        out.append(f"{_list(same)}: {_swap(list(before), list(after))}.")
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
            told.setdefault(says, []).append([HOLLOW.sub(r"before \1", v) for v in versions])
    # A range without a version is explained once, by _hollow; here it is told by the version that the list writes.
    write = lambda k, v: ("affected" if k == "empty" else SAYS[k]) + (f" ({_list([x for y in v for x in y], 6)})" if any(v) else "")      # noqa: E731
    return write(*next(iter(told.items()))) if len(told) == 1 else "; ".join(f"for {len(v)}, {write(k, v)}" for k, v in told.items())


def _kind(row):
    kinds = {c["kind"] for s in row["steps"][1:] for c in s["changes"]}
    # A record that is only published has no earlier statement about versions, so its first list is no change.
    if row["without_version"]:
        return "no_version"
    return ("turned" if kinds & {"now_not_affected", "now_affected"} else "versions" if kinds & {"other_versions", "versions_gone", "fix_gone"} else
            "fix" if kinds & {"fix_named", "fix_everywhere"} else "products" if kinds & {"added", "removed"} and row["steps"][0]["packages"] else None)


def _rejected(row):
    """The record was taken back. That goes before what became of its list."""
    return str(row["steps"][-1]["state"] or "").upper() == "REJECTED"


def _title(kind, row):
    record, changes = row["record"], [c for s in row["steps"][1:] for c in s["changes"]]
    if _rejected(row):
        return f"The CVE record of {record} was rejected on {day(row['steps'][-1]['at'])}."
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
        return f"The CVE record of {record} {'changed' if any(v in after for v in before) else 'replaced'} its affected versions: {_swap(before, after, 4) if after else f'{_list(before, 4)} became every version'}."
    if kind == "fix":
        return f"The CVE record of {record} now names a fixed version."
    return f"The CVE record of {record} changed which products it names."


def _means(kind, row):
    """What the statement means for someone who reads the record. Only what follows from the rules of the format."""
    out, changes = [], [(s["at"], c) for s in row["steps"][1:] for c in s["changes"]]
    if _rejected(row):
        out.append("The number should not be used any more. A copy of the record from before that day still describes a vulnerability.")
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
            out.append(f"A check on versions {_list(gone, 6)} can give another answer than before {moment(at)}." + (" The record says nothing about those versions any more: neither affected nor safe." if open_end and not _hollow(row) else ""))
    return " ".join(out) + _hollow(row)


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


def _form(row):
    """How the end of the listed ranges is written before and after, without the numbers: ("up to #", "before #"). None when the start of a
    range moved too, or when more than the listed versions changed: then it is no change of the same form."""
    changes = row["steps"][-1]["changes"]
    if not changes or _rejected(row) or any(c["kind"] != "other_versions" for c in changes):
        return None
    sides = [[re.fullmatch(r"(?:from (\S+) (?:and )?)?(up to|before) \S+", v) for c in changes for v in _versions(c[side])] for side in ("before", "after")]
    if not all(sides) or not all(m for side in sides for m in side) or {m[1] for m in sides[0]} != {m[1] for m in sides[1]}:
        return None
    old, new = ({m[2] for m in side} for side in sides)
    return (old.pop(), new.pop()) if len(old) == len(new) == 1 and old != new else None


def _author(row, state):
    """Who publishes the record, as the record itself says it."""
    return next((str(o["value"]) for o in reversed(list(state["observations"].values())) if o["record"] == row["record"] and o["field"] == "assigner" and o["value"]), None)


def _together(rows, state):
    """[one row, or several that belong together]: at least three records whose statement changed in the same way at nearly the same time,
    first those of one product, then those of one publisher that wrote its ranges in another form."""
    out, rest = [], []
    for group in _near(rows, lambda row: (_kind(row), tuple(sorted({p["name"] for p in row["steps"][-1]["says"]})))):
        (out if len(group) > 1 else rest).append(group)
    alone = [row for [row] in rest]
    same = {id(row): (who, form) for row in alone if (form := _form(row)) and (who := _author(row, state))}
    return out + _near(alone, lambda row: ("versions", same.get(id(row), row["record"])))


def _near(rows, key):
    """The limits are those of the open question about changes in bulk (`inquiry.py`), so both say the same."""
    from .inquiry import CLUSTER_MIN, CLUSTER_SPAN
    by, out = {}, []
    for row in rows:
        by.setdefault(key(row), []).append(row)
    for (kind, _), found in by.items():
        found.sort(key=lambda r: (datetime.fromisoformat(r["steps"][-1]["at"]), r["record"]))
        while found:
            start = datetime.fromisoformat(found[0]["steps"][-1]["at"])
            group = [r for r in found if datetime.fromisoformat(r["steps"][-1]["at"]) - start <= CLUSTER_SPAN]
            found = found[len(group):]
            out += [group] if kind in {"versions", "fix", "products"} and len(group) >= CLUSTER_MIN else [[r] for r in group]
    return out


DID = {"versions": "changed their affected versions", "fix": "now name a fixed version", "products": "changed which products they name"}


def _of_group(group, state):
    """Records that changed together, told once. Every record keeps its own line with its own source."""
    kind, names = _kind(group[0]), list(dict.fromkeys(p["name"] for r in group for p in r["steps"][-1]["says"]))
    form = _form(group[0]) if len({frozenset(p["name"] for p in r["steps"][-1]["says"]) for r in group}) > 1 else None
    at = [datetime.fromisoformat(r["steps"][-1]["at"]) for r in group]
    span = max(1, round((at[-1] - at[0]).total_seconds() / 60))
    told = [{"at": r["steps"][-1]["at"], "text": clean(f"{r['record']}: {_step(r['steps'][-1], False)}", 600), "url": r["steps"][-1]["url"] or "", "sha256": r["steps"][-1]["capture"]} for r in group]
    # Several records in one captured file would make lines that cannot be told apart, so the record leads each line.
    return {"kind": kind, "record": group[0]["record"], "records": [r["record"] for r in group][:60],
            "title": f"{len(group)} CVE records of {_author(group[0], state) if form else _list(names, 2)} {DID[kind]}{f' in the same way: “{form[0]}” became “{form[1]}”' if form else ''}, within {span} minute{'' if span == 1 else 's'}.",
            "means": (f"It is about {_list(names)}. " if form else "") + "The same kind of change in several records at nearly the same time can be one update of the administration. The records do not give a reason. A check on an earlier copy can give another answer." + _hollow(group[0]),
            "steps": told[:MAX_STEPS], "places": [], "open": [{"question": "Why were these records changed together?", "how": "The records give no reason. The author can say."}],
            "checked": [f"{sum(r['versions_read'] for r in group)} dated versions of these {len(group)} records were read.", *([f"The first {MAX_STEPS} are shown."] if len(group) > MAX_STEPS else [])]}


def ask_once(questions, stories):
    """Records that changed together have one question, not one each."""
    several = {record: s for s in stories if len(s["records"]) > 1 for record in s["records"]}
    out, asked = [], set()
    for q in questions:
        s = several.get(q["record"]) if q["subject"] == "versions" and q["text"].startswith("Why w") else None
        if s is None:
            out.append(q)
        elif s["id"] not in asked:
            asked.add(s["id"])
            out.append({**q, "text": clean(f"Why were the affected versions of {_list(s['records'], 12)} changed together? The records give no reason.", 4000), "record": s["record"]})
    return out


def tell(meaning, state, read, fresh=()):
    """Every story in the values of a run. `read` gives the full text of an observation; `fresh` are the new records that were followed."""
    from .inquiry import severity_context
    rows = [s for group in _together([r for r in meaning or [] if _kind(r)], state) if (s := _of_group(group, state) if len(group) > 1 else _of_versions(group[0], state, read))]
    rows += [_of_context(row, state) for row in severity_context(state["observations"])]
    rows += [s for cve in fresh if (s := _of_arrival(cve, state))]
    rows.sort(key=lambda s: (ORDER.index(s["kind"]), s["record"]))
    return [{"id": "s:" + sha256("|".join([s["kind"], s["record"], s["title"]]).encode())[:12], "records": [s["record"]], **s, "title": clean(s["title"], 400), "means": clean(s["means"], 900)} for s in rows[:MAX_STORIES]]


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
    return arr({"id": text(20), "kind": text(20), "record": text(40), "records": arr(text(40), 60), "title": text(400), "means": text(900),
                "steps": arr({"at": text(40), "text": text(600), "url": text(600), "sha256": text(64)}, MAX_STEPS),
                "places": arr({"publisher": text(160), "text": text(300), "url": text(600), "observation": text(40), "sha256": text(64)}, 12),
                "checked": arr(text(300), 6), "open": arr({"question": text(400), "how": text(400)}, 6)}, MAX_STORIES)
