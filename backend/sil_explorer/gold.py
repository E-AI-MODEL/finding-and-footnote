"""Golden nuggets: what stands out once a fact is followed over the whole chain.

The definition is the owner's, in docs/golden-nugget.md. Nothing here steers the research: NGBSE follows gaps without knowing
what they lead to, this module reviews the resulting chains and reports any rows outside its limit. The yardstick is
the chain (chain.py), not a pair of records. A chain holds a nugget only when all of this is so, read back from the journal:

  1. the change itself was seen, with a date, and the engine recorded a gap for it;
  2. the chain shows something that no station shows by itself: the change reached one step and stopped before another, a value
     went back to what it was before, a party that the later record does not name had it first, or a step leaves out what the steps around it
     name (a silent gap, silence.py: there is no change, so condition 1 is the recorded gap alone);
  3. ordinary explanations are ruled out: the usual refresh time has passed, and it did not take its ordinary route;
  4. the engine planted a seed for the gap, and no verified proposal names the record and both values;
  5. the engine's Blindspot review covered the record and ran a counter-check;
  6. a counter-check, asked as a seed of the same gap, completed without a match for the record and both terms.

A chain that misses one condition says which. There is no score. Loss, harm and effect are separate claims.
"""
from __future__ import annotations

from itertools import zip_longest
import json
import re
from pathlib import Path

from . import chain, receivers, silence
from .chain import gap_of
from .conclude import clean, sha256

MAX_CHECKS, MAX_ROWS = 3, chain.MAX_CHAINS
KNOWN = re.compile(r"^Known check ([0-9a-f]{12}): (\d+) public GitHub issues or pull requests, capture ([0-9a-f]{64})$")
FAILED = re.compile(r"^Known check ([0-9a-f]{12}): search failed, ([a-z_]+)$")
SEPARATE = " Whether anyone was misled or harmed is a separate question and is not established."
WHY = {"break": "It shows between which two steps of the chain the change got stuck. No station says so itself.",
       "return": "It shows that the chain moved twice for one value. Each version by itself looks final.",
       "party": "It shows whose addition stood in the CVE record first. The advisory gained the same one later and does not name that party.",
       "omission": "It shows a step that leaves out what the steps around it name. No change points at it, so comparing versions cannot show it."}
OTHERWISE = {"break": "The step can keep its own value on purpose, or still have the change in its queue.",
             "return": "The first change can have been a mistake that was put right.",
             "party": "Both can have taken the reference from a third place, at different moments. The order in time does not show who took it from whom.",
             "omission": silence.OTHERWISE}
NEXT = {"break": "Ask the owner of the step where it stopped whether that is meant, and look at the same chain again in a few days.",
        "return": "Look for the publisher's reason, and check whether a copy still holds the value in between.",
        "party": "Compare the reasons that both records give, and look at when a third source first showed the reference.",
        "omission": silence.NEXT}


SCANNED = "If you scan with Grype, compare the version that you run with the CVE record yourself. Look at the same chain again in a few days."


def kind_of(row):
    """What the chain shows that no station shows by itself, or None."""
    states = {s["state"] for s in row["stations"]}
    return "omission" if "omission" in row["phenomena"] else "party" if row["party"] else "break" if "followed" in states and states & {"stopped", "third_value"} else "return" if "return" in row["phenomena"] else None


def _missing(row):
    """The first condition a chain misses before anyone is asked anything."""
    states = {s["state"] for s in row["stations"]}
    if row["ordinary"]:
        return row["ordinary"]
    if kind_of(row) is None:
        return ("It is still within the usual refresh time." if "waiting" in states else
                "No step was seen that took the change over, so where it stopped cannot be told." if states & {"stopped", "third_value"} else
                "Every step that was seen followed." if "followed" in states else "No later step of the chain could be compared.")
    if kind_of(row) == "break" and "stopped" not in states:
        return "The step looked at it after the change and chose another value."
    return None if row["gap"] else "The engine recorded no gap for it."


def _term(value):
    """A value as an exact phrase for a search: its longest part without quotes, or None when it says too little."""
    parts = re.split(r"[\"'\\<>|`\n]+", str(value or ""))
    best = max((re.sub(r"\s+", " ", p).strip() for p in parts), key=len, default="")[:70].strip()
    return best if len(best) >= 2 and best not in {"absent", "null", "true", "false", "empty"} else None


def _query(row, state):
    """Both sides in one exact search, under the CVE number when an advisory gives it."""
    name, terms = row["record"], [_term(t) for t in row["terms"]]
    if name.startswith("GHSA-"):
        name = next((v for o in state["observations"].values() if o["record"] == name and o["field"] == "cve_id" and re.fullmatch(r"CVE-\d{4}-\d{4,}", v := str(o["value"]))), name)
    return " ".join(f'"{t}"' for t in dict.fromkeys([name, *terms])) if all(terms) else None


def _priority(row):
    # No numeric confidence. Give the scarce searches to a testable change before an open lead.
    return (bool(_missing(row)), kind_of(row) == "party", row["record"], row["key"])


def _chains(state, comparisons, captures, reference, coverage=None):
    """Share the display limit across all three tracks. Keep the previous order for small runs."""
    groups = [chain.build(state, comparisons, captures, reference),
              silence.chains(state, captures, reference), receivers.chains(state, captures)]
    count = sum(map(len, groups))
    if count <= MAX_ROWS:
        return [r for group in groups for r in group]
    if coverage is not None:
        coverage["chains_omitted"] = count - MAX_ROWS
    # Reserve room for each nonempty track. Never give an entire page to the first one.
    batches = zip_longest(*(sorted(group, key=_priority) for group in groups))
    return [r for batch in batches for r in batch if r is not None][:MAX_ROWS]


def _candidates(rows, state):
    """Only eligible leads use a slot. Rotate across kinds before repeating a kind."""
    groups = {}
    for row in sorted(rows, key=_priority):
        if not _missing(row) and (query := _query(row, state)):
            groups.setdefault(kind_of(row), []).append((row, query))
    for batch in zip_longest(*groups.values()):
        yield from (pair for pair in batch if pair)


def _count(doc):
    """A missing completion flag, malformed reply or truncated search cannot support a negative."""
    if not isinstance(doc, dict) or doc.get("incomplete_results") is not False:
        return None
    n, items = doc.get("total_count"), doc.get("items")
    if type(n) is not int or n < 0 or not isinstance(items, list) or (n == 0 and items):
        return None
    return n


def _history_complete(row, state, captures):
    """Replay the dated NVD response used by _elsewhere. A partial page cannot exclude an earlier reference."""
    from .pipeline import S
    cve = row["stations"][0]["record"]
    digests = {chain._digest(o) for o in state["observations"].values()
               if o["record"] == cve and o["field"].startswith("nvd_change:")}
    for digest in digests:
        try:
            raw = (Path(captures) / f"{digest}.bin").read_bytes()
            if sha256(raw) != digest:
                continue
            doc = json.loads(raw)
            changes = doc["cveChanges"]
            if (not isinstance(changes, list) or not changes or doc.get("startIndex") != 0
                    or type(doc.get("totalResults")) is not int or doc["totalResults"] != len(changes)):
                continue
            if all(change["cveId"] == cve and S.nvd_time(change["created"]) and isinstance(change["details"], list)
                   and all(isinstance(d, dict) and d.get("type") for d in change["details"])
                   for change in (r["change"] for r in changes)):
                return True
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            continue
    return False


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
    builder = Builder(p, final=False)
    checked = 0
    rows = _chains(state, builder.revisions() + builder.mentions(), builder.captures, p.window.reference.isoformat())
    for row, query in _candidates(rows, state):
        if checked == MAX_CHECKS or not p.can_act(searches=True):
            break
        checked += 1
        if kind_of(row) == "party":         # the other explanation is a third place that had it first; NVD's change log gives dates
            p.execute({"kind": "lookup", "route": "nvd-history", "target": row["stations"][0]["record"], "gap_id": row["gap"], "priority": 1, "reason": "Did a third source show the same reference first?"})
            state = p.ledger.read()["state"]
            if not _history_complete(row, state, builder.captures):
                continue
            if not p.can_act(searches=True):
                return
        cap = p.fetcher.get("api.github.com", "/search/issues", [("q", query), ("per_page", 1)])
        try:
            total = _count(cap.json()) if cap.status == "observed" else None
        except (ValueError, KeyError, TypeError):
            total = None
        source = p.source("https://api.github.com/search/issues", "GitHub issue search", "github-search")
        told = (f"{total} public GitHub issues or pull requests, capture {cap.sha256}" if type(total) is int else
                f"search failed, {cap.status if cap.status != 'observed' else 'incomplete_or_unreadable'}")
        seed = p.seed_for(row["gap"], f"Does a public issue or pull request already name both sides? {query}", source)
        p.finish(p.reserve(source, f"Known check {row['key']}: {told}", seed), "no_result", [])


def _known(row, state, captures):
    """(condition missed or None, text, attempt). The count is read again from the captured answer."""
    for aid, a in state["attempts"].items():
        if not a["seed_id"] or state["seeds"][a["seed_id"]]["gap_id"] != row["gap"]:
            continue
        if (m := FAILED.match(str(a["query"]))) and m[1] == row["key"]:
            return f"Whether others know it could not be checked ({m[2].replace('_', ' ')}).", "", aid
        if (m := KNOWN.match(str(a["query"]))) and m[1] == row["key"]:
            try:
                data = (Path(captures) / f"{m[3]}.bin").read_bytes()
                if sha256(data) == m[3] and _count(json.loads(data)) == int(m[2]):
                    n = int(m[2])
                    terms = "the missing and the listed product" if kind_of(row) == "omission" else "both terms"
                    return ((f"GitHub returned {n} {'match' if n == 1 else 'matches'} for {terms}. Their meaning still needs checking." if n else None),
                            "No public GitHub issue or pull request that names both sides was found. Other places were not searched.", aid)
            except (OSError, ValueError, KeyError, TypeError):
                pass
            return "The search response is incomplete or could not be verified.", "", aid
    return "Whether others know it was not checked: there was no room left, or no exact words to search for.", "", None


def _review(row, reviews):
    """The engine's own Blindspot review of one of the records, when it ran a counter-check."""
    names = {row["record"], *(s["record"] for s in row["stations"])}
    return next((r for r in reviews if r["record"] in names and r["counter_checks"]), None)


def _proposal(row, state, captures):
    """A hit is a lead. Require one captured PR for this gap with the identifier and both search terms."""
    urls = {hit["url"] for search in state["discovery_searches"].values()
            if search["provider"] == "github-prs" and row["gap"] in search["basis"]
            for hit in search.get("hits") or [] if isinstance(hit, dict) and hit.get("url")}
    if not urls or not (query := _query(row, state)):
        return None
    terms = re.findall(r'"([^"]+)"', query)
    for o in state["observations"].values():
        m = re.fullmatch(r"issue_state:([^#]+/[^#]+)#(\d+)", o["field"])
        if not m or (url := f"https://github.com/{m[1]}/pull/{m[2]}") not in urls:
            continue
        try:
            digest = chain._digest(o)
            raw = (Path(captures) / f"{digest}.bin").read_bytes()
            doc = json.loads(raw)
            if sha256(raw) != digest or doc.get("html_url") != url:
                continue
            text = " ".join(f"{doc.get('title') or ''} {doc.get('body') or ''}".split())
            if all(re.search(r"(?<![\w.-])" + re.escape(t) + r"(?![\w-]|\.\d)", text, re.I) for t in terms):
                return f"Pull request {m[1]}#{m[2]} names the record and both terms. Check its explanation."
        except (OSError, ValueError, AttributeError, TypeError):
            continue
    return None


def _trail(row, state, check, review, captures):
    """The steps the engine took from this gap, each with its journal ID."""
    gap = state["gaps"][row["gap"]]
    rows = [{"step": "gap", "id": row["gap"], "status": gap["type"], "text": clean(row.get("question") or (gap["question"] if "claim:" not in gap["question"] else "What explains the recorded difference between these two sources?"), 600)}]
    # The planner makes one candidate per source it could ask; the first stands for the seed of this gap.
    planned = [cid for cid, s in state["seed_candidates"].items() if s.get("origin") == "rule" and s["gap_id"] == row["gap"]]
    rows += [{"step": "seed", "id": cid, "status": "weightless", "text": clean(state["seed_candidates"][cid].get("expected") or "A dated record that explains or refutes the gap", 600)} for cid in planned[:1]]
    explained = _proposal(row, state, captures)
    for aid, a in state["attempts"].items():
        if aid != check and a["seed_id"] and state["seeds"][a["seed_id"]]["gap_id"] == row["gap"]:
            rows.append({"step": "question", "id": aid, "status": a["status"] or "not_finished", "text": clean(state["seeds"][a["seed_id"]]["question"], 600)})
    for sid, s in state["discovery_searches"].items():
        if row["gap"] in s["basis"]:
            hits = len(s.get("hits") or [])
            rows.append({"step": "question", "id": sid, "status": s["status"], "text": clean(f"Search {s['provider'].replace('-', ' ')} for {s['query']}: {hits} found", 600)})
    if review:
        rows.append({"step": "blindspot", "id": review["id"], "status": "self_review", "text": clean("; ".join(review["counter_checks"]), 600)})
    if check:
        a = state["attempts"][check]
        rows.append({"step": "counter_check", "id": check, "status": a["status"], "text": clean(state["seeds"][a["seed_id"]]["question"], 600)})
    return rows[:64], explained, bool(planned)


def report(state, comparisons, captures, reference, reviews, coverage=None):
    """(nuggets, chains), from comparisons that passed validation and from the journal. Nothing is taken from the builder."""
    rows, chains = [], []
    for row in _chains(state, comparisons, captures, reference, coverage):
        missing, known, check, kind = _missing(row), "", None, kind_of(row)
        if not missing and kind == "party" and not _history_complete(row, state, captures):
            missing = "NVD change history was unavailable or incomplete. An earlier source is still possible."
        if not missing:
            missing, known, check = _known(row, state, captures)
        review = _review(row, reviews)
        trail, explained, planned = _trail(row, state, check, review, captures) if row["gap"] else ([], None, False)
        missing = missing or explained or (None if planned else "The engine planted no seed for it.") or (None if review else "The Blindspot review ran no counter-check for it.")
        cid = "k:" + row["key"]
        chains.append({"id": cid, "record": row["record"], "subject": row["subject"], "label": clean(row["label"], 80), "title": row["title"], "phenomena": row["phenomena"],
                       "missing": clean(missing, 200) if missing else None, "stations": row["stations"], "comparison_ids": row["comparison_ids"],
                       **({"follow_up": {"question": row["question"], "next": row["next"], "trail": trail}} if kind == "omission" else {})})
        if missing:
            continue
        held = [s["publisher"] for s in row["stations"] if s["state"] in {"stopped", "leaves_out"}]
        if kind == "party":
            seen = row.get("seen") or []
            known += (f" Also listed by {', '.join(seen)}, with no earlier date in what was read." if seen else " No third source that lists it was read, so a common origin is not ruled out.")
        rows.append({"id": "g:" + row["key"], "chain": cid, "kind": kind, "record": row["record"], "title": row["title"], "why": WHY[kind] + SEPARATE,
                     "otherwise": OTHERWISE[kind], "known": known, "next": SCANNED if receivers.SCANNER_NAME in held else NEXT[kind], "stopped": len(held), "trail": trail})
    return rows, chains


def attach(finding, state, comparisons, captures, result, url_ok):
    """Put chains and nuggets in the finding, whatever the builder wrote there. Only a finished run has asked its counter-check,
    so an interim result names none."""
    finding.pop("gold", None)
    finding.pop("chains", None)
    finding.pop("chains_omitted", None)
    if result is None:
        return
    rows, chains = report(state, comparisons, captures, result["window"]["reference_utc"], (finding.get("review") or {}).get("blindspots", []), finding)
    # An address outside the source list is no link, but the station stays.
    finding["chains"] = [{**c, "stations": [{**s, "url": s["url"] if url_ok(s["url"]) else ""} for s in c["stations"]]} for c in chains]
    if rows:
        finding["gold"] = rows


def schema(text, arr, opt, number, optional):
    """The strict shape of both parts, mirrored in src/lib/sil.schema.ts."""
    station = {"function": text(3), "step": text(40), "publisher": text(160), "record": text(40), "state": text(20), "value": text(300), "version_at": opt(text(40)),
               "url": text(600), "observation": text(40), "sha256": text(64)}
    trail = arr({"step": text(20), "id": text(100), "status": text(40), "text": text(600)}, 64)
    return {"chains_omitted": number, "chains": arr({"id": text(20), "record": text(40), "subject": text(20), "label": text(80), "title": text(400), "phenomena": arr(text(20), 6), "missing": opt(text(200)),
                           "stations": arr(station, chain.MAX_STATIONS), "comparison_ids": arr(text(20), 2048),
                           "follow_up": optional({"question": text(300), "next": text(300), "trail": trail})}, MAX_ROWS),
            "gold": arr({"id": text(20), "chain": text(20), "kind": text(10), "record": text(40), "title": text(400), "why": text(300), "otherwise": text(300), "known": text(300),
                         "next": text(300), "stopped": number, "trail": trail}, MAX_ROWS)}
