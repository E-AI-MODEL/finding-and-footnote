"""Golden nuggets: what the run really learned by following a gap in the security information chain.

The definition is the owner's, in docs/golden-nugget.md. Nothing here steers the research: NGBSE follows gaps without knowing
what they lead to, every finding stays in the report, and this module only looks afterwards at what stands out above the rest.
A lead is promoted only when every condition holds, each read back from the journal and the run result:

  1. it starts from a gap that the engine recorded, not from a pattern in a text;
  2. it takes dated records of different parties in the chain to see it;
  3. it matters for understanding the chain: a date, an instruction, a severity, a listing, a version that two records call
     differently (worked out from the ranges, never guessed), or a party that nobody names as the origin of a change;
  4. ordinary explanations are ruled out: the usual refresh time has passed, and the change did not take its ordinary route;
  5. the engine planted a seed for it, and what it asked brought back no pull request that may hold the reason;
  6. the Blindspot review of the engine covered the record and ran at least one counter-check;
  7. a counter-check, asked as a seed of the same gap, found nobody in public GitHub issues who names both sides.

A lead that misses one condition is not shown as a nugget; the scan names it with what is missing. There is no score.
Loss, harm and effect on a reader are separate claims, never part of a nugget. A signal that a source publishes itself, such
as a new catalogue entry or a changed page of an AI product, is no nugget.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta
from pathlib import Path

from .conclude import clean, effective, en_date, low, sha256, who

MAX_CHECKS, MAX_ROWS, MAX_NEAR = 3, 64, 256
LAG = timedelta(hours=72)       # the engine's own allowance for NVD (edges E4 and E5 in sil-config.json)
KNOWN = re.compile(r"^Known check ([0-9a-f]{12}): (\d+) public GitHub issues or pull requests, capture ([0-9a-f]{64})$")
FAILED = re.compile(r"^Known check ([0-9a-f]{12}): search failed, ([a-z_]+)$")
SHAPES = ("other_party", "copy_left_behind", "issue_left_behind", "removal_left_behind", "versions_left_behind")

SUBJECT = {"due_date": "deadline", "cisa_action_due": "deadline", "required_action": "instruction", "cisa_required_action": "instruction",
           "cna_affected": "versions", "severity": "severity", "cvss_v3_vector": "severity", "cvss_v4_vector": "severity",
           "cna_cvssv3_1_vector": "severity", "listed": "listing", "withdrawn_at": "listing", "ransomware_use": "listing"}
WHY = {"deadline": "The chain now holds two dates for one obligation: the revision did not reach this representation.",
       "instruction": "The chain now holds two instructions for one vulnerability: the revision did not reach this representation.",
       "severity": "The chain now holds two assessments where one is taken from the other.",
       "listing": "The chain now holds two statuses for one record: the withdrawal or change did not reach this representation.",
       "origin": "It shows a party that shaped the advisory and that the advisory does not name: a dependency that stays out of sight."}
SEPARATE = " Whether anyone was misled or harmed is a separate question and is not established."
OTHERWISE = {"other_party": "Both can have taken the reference from a third place, at different moments.",
             "copy_left_behind": "The copy can hold its own assessment on purpose, or read the source at another moment.",
             "issue_left_behind": "The issue can be abandoned, or kept as a record of what was known then.",
             "removal_left_behind": "The other source can keep the entry on purpose, as history.",
             "versions_left_behind": "NVD can still have the record in its queue: a changed record is not always analysed again."}
NEXT = {"other_party": "Compare the reasons that both records give for the change, and check whether this party shaped other advisories too.",
        "copy_left_behind": "Ask the owner of the copy whether the difference is meant. Check the same two records again in a few days.",
        "issue_left_behind": "Tell the owner of the issue that the source has changed, and check whether tools read from it.",
        "removal_left_behind": "Look for a dated reason from CISA, then ask the owner of the copy whether it follows removals.",
        "versions_left_behind": "Compare both version lists by hand, then report the difference to NVD if it is not meant."}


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


def _side(role, panel, state):
    oid = _obs(state, panel["evidence_ref"])
    return {"role": role, "publisher": panel["publisher"], "record": panel["record"], "value": clean(panel["value"], 300), "version_at": panel["effective_at"],
            "url": panel["url"], "observation": oid or "", "sha256": _digest(state["observations"][oid]) if oid else ""}


def gap_of(state, observations, kind):
    """The recorded gap that rests on these observations. The newest engine record wins when the basis grew."""
    want = {o for o in observations if o}
    found = [gid for gid, g in state["gaps"].items() if want and g.get("type") == kind and want <= set(g["basis"])]
    if kind == "claim_evidence":
        found = [gid for gid in found if any(state["claims"][b]["statement"].startswith("[difference]") for b in state["gaps"][gid]["basis"] if b in state["claims"])]
    return found[-1] if found else None


def _lead(shape, c, moved, stayed, gap, title, said, terms, missing=None):
    subject = "origin" if shape == "other_party" else SUBJECT[c["field"]]
    return {"shape": shape, "record": c["record"], "subject": subject, "field_label": c["field_label"], "title": clean(title, 400), "gap": gap,
            "sides": [moved, *stayed], "comparison_ids": [c["id"]], "said": said, "terms": terms, "missing": missing}


def _term(value):
    """A value as an exact phrase for a search: its first line without quotes, or None when it says too little."""
    parts = re.split(r"[\"'\\<>|`\n]+", str(value))
    best = max((re.sub(r"\s+", " ", p).strip() for p in parts), key=len, default="")[:70].strip()
    return best if len(best) >= 2 and best not in {"absent", "null", "true", "false", "empty"} else None


NUMERIC = re.compile(r"\d+(?:\.\d+){1,3}")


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


def _readable(ranges):
    """The version data of NVD in words, for one line."""
    out = []
    for criteria, start, after, last, before, vulnerable in ranges:
        if vulnerable and criteria.split(":")[5] == "*":
            out.append(" ".join(x for x in (f"from {start}" if start else f"after {after}" if after else "", f"before {before}" if before else f"up to {last}" if last else "") if x) or "every version")
    return clean("Vulnerable: " + ("; ".join(out) or "single versions only"), 300)


def _versions(c, state, captures):
    """The CVE record changed its affected versions; the version data of NVD now says something else about the same version."""
    from .public import expand
    old, new = (_obs(state, p["evidence_ref"]) for p in c["panels"])
    obs = state["observations"]

    def newest(field, host):
        return max((oid for oid, o in obs.items() if o["record"] == c["record"] and o["field"] == field and host in o["locator"]), key=lambda oid: str(obs[oid]["version_at"]), default=None)

    def read(oid, channel):
        o = obs[oid]
        return expand(o["value"], _digest(o), channel, o["record"], o["field"], captures)
    nvd, live = newest("cpe_ranges", "services.nvd.nist.gov"), newest("cna_affected", "cveawg.mitre.org")
    if not old or not new or not nvd:
        return None
    try:
        before, after, ranges = _stated(read(old, "cvelist-git")), _stated(read(new, "cvelist-git")), json.loads(read(nvd, "nvd-api"))
        if live:        # what the record dropped again is no gap
            now = _stated(read(live, "cve-services"))
            after = (after[0] & now[0], after[1] & now[1])
        products = {tuple(r[0].split(":")[3:5]) for r in ranges}
        if not ranges or len(products) != 1:
            return None         # no version data of its own yet, or several products that cannot be told apart
        missed = sorted((r for r in after[0] - before[0] if _covers(ranges, r[0]) is False), key=lambda r: _number(r[0]))
        flagged = sorted((v for v in after[1] - before[1] if _covers(ranges, v)), key=_number)
    except (ValueError, TypeError, AttributeError, IndexError):
        return None
    if not missed and not flagged:
        return None             # NVD followed, or the change makes no difference for any version
    day, record = _day(c["panels"][1]["effective_at"]), c["record"]
    if missed:
        shown = ", ".join(f"{a} and later, before {b}" for a, b in missed[:3])
        title = f"Since {day} the CVE record of {record} calls these versions affected: {shown}. NVD's own product list (CPE) leaves {"this range" if len(missed) == 1 else "these ranges"} out."
        why, term = "Two steps of the chain say something else: the CVE record calls these versions vulnerable, the list that tools match on leaves them out.", missed[0][1]
        value = "Affected: " + "; ".join(f"from {a} before {b}" for a, b in missed)
    else:
        shown = ", ".join(flagged[:3])
        title = f"Since {day} the CVE record of {record} gives {shown} as {'a version' if len(flagged) == 1 else 'versions'} with the fix. NVD's own product list (CPE) still counts {'it' if len(flagged) == 1 else 'them'} as vulnerable."
        why, term = "Two steps of the chain say something else: the CVE record calls this version fixed, the list that tools match on calls it vulnerable.", flagged[0]
        value = "With the fix: " + "; ".join(flagged)
    changed = _when(c["panels"][1]["effective_at"])
    events = [o for o in obs.values() if o["record"] == record and o["field"].startswith("nvd_change:")]
    later = [o for o in events if (at := _when(o["version_at"])) and changed and at >= changed]
    missing = ("The change history of NVD was not read." if not events else
               "NVD changed its version data after this change, so it did look at it." if any("CPE" in o["value"] for o in later) else None)
    taken = next((o for o in sorted(later, key=lambda o: str(o["version_at"])) if "Affected" in o["value"]), None)
    o = obs[nvd]
    stayed = {"role": "stayed", "publisher": "NVD", "record": record, "value": _readable(ranges), "version_at": o["version_at"],
              "url": f"https://nvd.nist.gov/vuln/detail/{record}", "observation": nvd, "sha256": _digest(o)}
    lead = _lead("versions_left_behind", c, {**_side("moved", c["panels"][1], state), "value": clean(value, 300)}, [stayed], gap_of(state, [old, new], "temporal_change"), title,
                 f"NVD took in the changed record on {_day(taken['version_at'])}, but the change did not reach its own product list." if taken else "Neither record mentions the other.", [term, "NVD"], missing)
    return {**lead, "why": why, "rank": 0 if missed else 1}


def _origin(c, state):
    """An advisory gained a reference that another party had put in the CVE record first: a relation that neither record names."""
    o, obs = c["origin"], state["observations"]
    seen = {x["field"]: oid for oid, x in obs.items() if x["record"] == o["record"] and x["version_at"] == o["version_at"] and _digest(x) == o["captures"][1]}
    maker = str(obs[seen["assigner"]]["value"]) if "assigner" in seen else ""
    others = [name for name in o["containers"] if name.lower() != maker.lower()]
    by, many = ", ".join(others or o["containers"]) or "an unknown party", len(o["added"]) > 1
    first = seen.get("adp_containers") or seen.get("cna_updated_at") or seen.get("assigner")
    if first is None:
        return None
    moved = {"role": "first", "publisher": "CVE Program", "record": o["record"], "value": clean(f"Added by {by}: " + ", ".join(o["added"]), 300), "version_at": o["version_at"],
             "url": o["url"], "observation": first, "sha256": o["captures"][1]}
    later = {**_side("later", c["panels"][1], state), "value": clean("Added: " + ", ".join(o["added"]), 300)}
    missing = (None if others and maker and len(others) == len(o["containers"]) else
               "This is the ordinary route: the maker of the CVE record added it there itself." if maker else "Who made the CVE record is not recorded.")
    return _lead("other_party", c, moved, [later], gap_of(state, [_obs(state, p["evidence_ref"]) for p in c["panels"]], "temporal_change"),
                 f"{by} added {'references' if many else 'a reference'} to the CVE record of {o['record']} on {_day(o['version_at'])}. The advisory {c['record']} showed the same {'ones' if many else 'one'} later.",
                 "The advisory does not name this party, and that it took the reference from there is not proven.", [c["record"], _term(o["added"][0])], missing)


def leads(state, comparisons, captures, reference):
    """Every gap between records that could be a nugget, one per record and subject, with the first condition it misses."""
    out, now = {}, _when(reference)
    obs = state["observations"]
    noticed = {(c["record"], SUBJECT.get(c["field"])) for c in comparisons if c["kind"] == "mention" and c["result"] == "both_values_shown"}

    def add(lead):
        if lead is None:
            return
        key = (lead["record"], lead["subject"])
        if not lead["gap"] and not lead["missing"]:
            lead["missing"] = "The engine recorded no gap for it."
        moved = _when(lead["sides"][0]["version_at"])
        if not lead["missing"] and lead["shape"] not in {"copy_left_behind", "other_party"} and not (moved and now and now - moved > LAG):
            lead["missing"] = "It is still within the usual refresh time."
        if not lead["missing"] and key in noticed:
            lead["missing"] = "A public issue already names both sides."
        if key not in out or (out[key]["missing"] and not lead["missing"]):
            out[key] = lead
        elif bool(out[key]["missing"]) == bool(lead["missing"]):
            have = {(s["url"], s["value"]) for s in out[key]["sides"]}
            out[key]["sides"] += [s for s in lead["sides"][1:] if (s["url"], s["value"]) not in have]
            out[key]["comparison_ids"] += [i for i in lead["comparison_ids"] if i not in out[key]["comparison_ids"]]

    for c in sorted(comparisons, key=lambda c: (c["kind"], c["record"], c["field"], c["id"])):
        if "origin" in c:
            add(_origin(c, state))
        if c["field"] not in SUBJECT:
            continue
        a, b = c["panels"][0], c["panels"][1]
        if c["kind"] == "lineage" and effective(c) == "different":
            timing = (c["analysis"] or {}).get("timing")
            pair = [_obs(state, p["evidence_ref"]) for p in (a, b)]
            add(_lead("copy_left_behind", c, _side("moved", a, state), [_side("stayed", b, state)], gap_of(state, pair, "claim_evidence"),
                      f"{who(a)} gives “{clean(en_date(a['value']), 90)}” as {low(c['field_label'])} of {c['record']}. {who(b)}, which takes it from there, shows “{clean(en_date(b['value']), 90)}”.",
                      "Neither record says that the other differs.", [_term(a["value"]), _term(b["value"])],
                      None if timing in {"persistence_candidate", "differs_after_refresh"} else
                      "It is still within the usual refresh time." if timing == "within_expected_refresh" else "Which of the two came first cannot be told."))
        elif c["kind"] == "mention" and c["result"] == "earlier_value_shown" and c["analysis"].get("issue_state") == "open":
            old, new = c["analysis"]["old_value"], c["analysis"]["new_value"]
            add(_lead("issue_left_behind", c, _side("moved", a, state), [_side("stayed", b, state)], gap_of(state, [_obs(state, a["evidence_ref"])], "temporal_change"),
                      f"{who(a)} moved the {low(c['field_label'])} of {c['record']} from {en_date(old)} to {en_date(new)}. An open public issue still shows only {en_date(old)}.",
                      "The issue does not mention the change.", [_term(old), _term(new)]))
        elif c["kind"] == "revision" and c["field"] == "listed" and b["value"] == "false":
            kept = sorted((oid for oid, o in obs.items() if o["record"] == c["record"] and o["field"] == "cisa_exploit_add"), key=lambda oid: str(obs[oid]["version_at"]))
            newest = max((o for o in obs.values() if o["record"] == c["record"] and o["field"] == "listed" and "/kev-data/" in o["locator"]), key=lambda o: str(o["version_at"]), default=None)
            if kept and newest and newest["value"] == "false":
                o = obs[kept[-1]]
                stayed = {"role": "stayed", "publisher": "NVD", "record": c["record"], "value": clean("Added to the CISA list on " + _day(o["value"]), 300),
                          "version_at": o["version_at"], "url": f"https://nvd.nist.gov/vuln/detail/{c['record']}", "observation": kept[-1], "sha256": _digest(o)}
                add(_lead("removal_left_behind", c, _side("moved", b, state), [stayed], gap_of(state, [_obs(state, p["evidence_ref"]) for p in (a, b)], "temporal_change"),
                          f"CISA took {c['record']} off its list of exploited vulnerabilities on {_day(b['effective_at'])}. NVD still shows it as listed.",
                          "NVD does not mention the removal.", ["removed", "KEV"]))
        elif c["kind"] == "revision" and c["field"] == "cna_affected" and b["channel"] == "cvelist-git" and all(p["evidence_ref"] for p in (a, b)):
            add(_versions(c, state, captures))
    for lead in out.values():
        lead["key"] = sha256(f"{lead['record']}|{lead['subject']}|{lead['sides'][0]['value']}|{lead['sides'][1]['value']}".encode())[:12]
    # Within one shape, what a reader misses comes before what a reader is told too much.
    return sorted(out.values(), key=lambda x: (bool(x["missing"]), SHAPES.index(x["shape"]), x.get("rank", 0), x["record"], x["subject"]))


def _query(lead, state):
    """Both sides of the gap in one exact search, under the CVE number when an advisory gives it."""
    name = lead["record"]
    if name.startswith("GHSA-"):
        name = next((v for o in state["observations"].values() if o["record"] == name and o["field"] == "cve_id" and re.fullmatch(r"CVE-\d{4}-\d{4,}", v := str(o["value"]))), name)
    return " ".join(f'"{t}"' for t in [name, *lead["terms"]]) if all(lead["terms"]) else None


def collect(p):
    """The counter-check: does anyone already name both sides? Asked as a seed of the gap itself, so it stands in its trail."""
    from ngbse import seeds
    from .public import Builder
    if not p.can_act(searches=True):
        return
    p.detect_revisions()
    p.compare()
    p.explain()
    seeds.plan(p.ledger, allowed_sources=(), max_new_calls=0)       # records the gaps of the last round too
    state = p.ledger.read()["state"]
    build = Builder(p, final=False)
    checked = 0
    for lead in leads(state, build.revisions() + build.lineage() + build.mentions(), build.captures, p.window.reference.isoformat()):
        query = _query(lead, state)
        if lead["missing"] or query is None or checked == MAX_CHECKS or not p.can_act(searches=True):
            continue
        checked += 1
        cap = p.fetcher.get("api.github.com", "/search/issues", [("q", query), ("per_page", 1)])
        try:
            total = cap.json()["total_count"] if cap.status == "observed" else None
        except (ValueError, KeyError, TypeError):
            total = None
        source = p.source("https://api.github.com/search/issues", "GitHub issue search", "github-search")
        told = (f"{total} public GitHub issues or pull requests, capture {cap.sha256}" if type(total) is int else
                f"search failed, {cap.status if cap.status != 'observed' else 'unreadable'}")
        seed = p.seed_for(lead["gap"], f"Does a public issue or pull request already name both sides? {query}", source)
        p.finish(p.reserve(source, f"Known check {lead['key']}: {told}", seed), "no_result", [])


def _known(lead, state, captures):
    """(condition missed or None, text, attempt). The count is read again from the captured answer."""
    for aid, a in state["attempts"].items():
        if not a["seed_id"] or state["seeds"][a["seed_id"]]["gap_id"] != lead["gap"]:
            continue
        if (m := FAILED.match(str(a["query"]))) and m[1] == lead["key"]:
            return f"Whether others know it could not be checked ({m[2].replace('_', ' ')}).", "", aid
        if (m := KNOWN.match(str(a["query"]))) and m[1] == lead["key"]:
            try:
                data = (Path(captures) / f"{m[3]}.bin").read_bytes()
                if sha256(data) == m[3] and json.loads(data)["total_count"] == int(m[2]):
                    n = int(m[2])
                    return ((f"{n} public {'issue or pull request names' if n == 1 else 'issues or pull requests name'} both sides already." if n else None),
                            "No public GitHub issue or pull request that names both sides was found. Other places were not searched.", aid)
            except (OSError, ValueError, KeyError, TypeError):
                pass
            return "The recorded search answer does not match its hash.", "", aid
    return "Whether others know it was not checked: there was no room left, or no exact words to search for.", "", None


def _review(lead, reviews):
    """The engine's own Blindspot review of one of the records, when it ran a counter-check."""
    names = {lead["record"], *(s["record"] for s in lead["sides"])}
    return next((r for r in reviews if r["record"] in names and r["counter_checks"]), None)


def _trail(lead, state, check, review):
    """The steps the engine took from this gap, each with its journal ID."""
    gap = state["gaps"][lead["gap"]]
    rows = [{"step": "gap", "id": lead["gap"], "status": gap["type"], "text": clean(gap["question"] if "claim:" not in gap["question"] else "What explains the recorded difference between these two sources?", 600)}]
    # The planner makes one candidate per source it could ask; the first stands for the seed of this gap.
    planned = [cid for cid, s in state["seed_candidates"].items() if s.get("origin") == "rule" and s["gap_id"] == lead["gap"]]
    rows += [{"step": "seed", "id": cid, "status": "weightless", "text": clean(state["seed_candidates"][cid].get("expected") or "A dated record that explains or refutes the gap", 600)} for cid in planned[:1]]
    explained = None
    for aid, a in state["attempts"].items():
        if aid != check and a["seed_id"] and state["seeds"][a["seed_id"]]["gap_id"] == lead["gap"]:
            rows.append({"step": "question", "id": aid, "status": a["status"] or "not_finished", "text": clean(state["seeds"][a["seed_id"]]["question"], 600)})
    for sid, s in state["discovery_searches"].items():
        if lead["gap"] in s["basis"]:
            hits = len(s.get("hits") or [])
            rows.append({"step": "question", "id": sid, "status": s["status"], "text": clean(f"Search {s['provider'].replace('-', ' ')} for {s['query']}: {hits} found", 600)})
            if s["provider"] == "github-prs" and hits:
                explained = "A pull request names this advisory and may hold the reason."
    if review:
        rows.append({"step": "blindspot", "id": review["id"], "status": "self_review", "text": clean("; ".join(review["counter_checks"]), 600)})
    if check:
        a = state["attempts"][check]
        rows.append({"step": "counter_check", "id": check, "status": a["status"], "text": clean(state["seeds"][a["seed_id"]]["question"], 600)})
    return rows[:64], explained, bool(planned)


def report(state, comparisons, captures, reference, reviews):
    """(nuggets, scan), from comparisons that passed validation and from the journal. Nothing is taken from the builder."""
    rows, near = [], []
    found = leads(state, comparisons, captures, reference)
    for lead in found:
        missing, known, check = (lead["missing"], "", None) if lead["missing"] else _known(lead, state, captures)
        review = _review(lead, reviews)
        trail, explained, planned = _trail(lead, state, check, review) if lead["gap"] else ([], None, False)
        missing = missing or explained or (None if planned else "The engine planted no seed for it.") or (None if review else "The Blindspot review ran no counter-check for it.")
        if not missing and any(not s["observation"] or not s["sha256"] for s in lead["sides"][:2]):
            missing = "One side has no recorded value."
        if missing:
            near.append({"record": lead["record"], "title": lead["title"], "missing": clean(missing, 200)})
            continue
        rows.append({"id": "g:" + lead["key"], "shape": lead["shape"], "record": lead["record"], "subject": lead["subject"], "title": lead["title"],
                     "gap": clean(f"{lead['said']} It shows only when the records are laid side by side.", 300), "why": (lead.get("why") or WHY[lead["subject"]]) + SEPARATE, "otherwise": OTHERWISE[lead["shape"]],
                     "known": known, "next": NEXT[lead["shape"]], "sides": [s for s in lead["sides"] if s["observation"]][:24], "comparison_ids": lead["comparison_ids"][:64], "trail": trail})
    return rows[:MAX_ROWS], {"leads": len(found), "found": len(rows), "near": near[:MAX_NEAR]}


def attach(finding, state, comparisons, captures, result, url_ok):
    """Put the nuggets in the finding, whatever the builder wrote there. Only a finished run has asked its counter-check,
    so an interim result never names one."""
    finding.pop("gold", None)
    finding.pop("gold_scan", None)
    if result is None:
        return
    rows, scan = report(state, comparisons, captures, result["window"]["reference_utc"], (finding.get("review") or {}).get("blindspots", []))
    if rows := [r for r in rows if all(url_ok(s["url"]) for s in r["sides"])]:
        finding["gold"] = rows
    finding["gold_scan"] = {**scan, "found": len(rows)}


def schema(text, arr, opt, number):
    """The strict shape of both parts, mirrored in src/lib/sil.schema.ts."""
    side = {"role": text(10), "publisher": text(160), "record": text(40), "value": text(300), "version_at": opt(text(40)), "url": text(600), "observation": text(40), "sha256": text(64)}
    return {"gold": arr({"id": text(20), "shape": text(30), "record": text(40), "subject": text(20), "title": text(400), "gap": text(300), "why": text(300), "otherwise": text(300),
                         "known": text(300), "next": text(300), "comparison_ids": arr(text(20), 64), "sides": arr(side, 24),
                         "trail": arr({"step": text(20), "id": text(100), "status": text(40), "text": text(600)}, 64)}, MAX_ROWS),
            "gold_scan": {"leads": number, "found": number, "near": arr({"record": text(40), "title": text(400), "missing": text(200)}, MAX_NEAR)}}
