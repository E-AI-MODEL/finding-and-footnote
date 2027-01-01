"""Everything a finding states on top of its comparisons, derived from the comparisons alone.

The headline, the answer sentence, the arrows, the counts and the status are never taken from the
builder as they are: validate.py calls derive() on the comparisons that survived validation, so a
comparison that was removed or lost its hand-over claim cannot leave a sentence or an arrow behind.
Texts are fixed English templates filled with recorded values; no model writes any of it.
"""
from __future__ import annotations

import hashlib
import re

from .interpret import PUBLISHERS
from .external_sources import PUBLISHERS as EXTRA_PUBLISHERS

MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
          "November", "December")
CHANNEL_GROUP = {"kev-git": "cisa", "kev-csv": "cisa", "kev-feed": "cisa", "nvd-api": "nvd", "cve-services": "cve",
                 "cvelist-git": "cve", "github-api": "github", "advisory-db-git": "github", "osv-api": "osv",
                 "epss-api": "epss", "github-issue": "issues", **{k: k for k in EXTRA_PUBLISHERS}}
GROUP_LABEL = {key: label for key, (label, _) in PUBLISHERS.items()} | {"agent-docs": "AI agent documentation", "ubuntu-osv": "Canonical Ubuntu OSV (CC BY-SA 4.0)"}
# Bookkeeping fields: a change here rarely answers a question, so it never leads.
MINOR = {"references", "references_count", "details_sha", "aliases", "cve_id", "notes", "nvd_published_at"}
FIELD_NAME = {"due_date": "the remediation due date", "cisa_action_due": "the remediation due date",
              "required_action": "the required action", "cisa_required_action": "the required action",
              "severity": "the severity", "state": "the record state", "vuln_status": "the NVD status",
              "ransomware_use": "the ransomware flag", "epss_percentage": "the EPSS score", "cwes": "the weakness (CWE)",
              "vulnerability_name": "the vulnerability name", "cisa_vulnerability_name": "the vulnerability name",
              "date_added": "the date added to the CISA KEV catalog", "cisa_exploit_add": "the date added to the CISA KEV catalog",
              "details_sha": "the description", "withdrawn_at": "the withdrawal date", "references": "the references",
              "references_count": "the reference count", "listed": "the CISA KEV listing", "summary": "the summary", "affected_versions": "the affected versions"}
# Words two publishers use for one severity level. A difference in wording only is not a difference in assessment.
SEVERITY_LEVEL = {"moderate": "medium"}
LEVELS = ("low", "medium", "high", "critical")
# A severity that a text states about itself: "**Severity**: Critical (CVSS 9.9)". The score is read after a version such as "CVSS 3.1".
STATED = re.compile(r"\bseverity\b[*_\s]{0,4}[:|][*_\s|]{0,6}(critical|high|medium|moderate|low)\b"
                    r"(?:[^\n\w]{0,4}cvss(?:[ :]*v?[234](?:\.\d)?(?=[^\d.]))?[^\n\d]{0,20}(\d{1,2}\.\d)\b)?", re.I)
DIFFERS = {"different", "earlier_value_shown", "both_values_shown"}
NO_RESULT = {"no_sources": "No sources were found for this query.",
             "insufficient_evidence": "Sources were found, but nothing that can be compared.",
             "rate_limited": "The check did not complete: the sources are rate limiting requests.",
             "source_unavailable": "The check did not complete: the sources could not be read.",
             "timeout": "Time ran out before anything could be compared.",
             "cancelled": "Stopped before anything could be compared.",
             "in_progress": "Nothing to show yet."}
RECORD_HOLDERS = {GROUP_LABEL[g] for g in ("cve", "nvd", "github", "osv")}      # they keep a record per vulnerability
OBSERVED_ONLY = "Compared only; propagation between these sources is not proven."


def clean(text, limit):
    text = "".join(ch if ch >= " " and ch != "\x7f" else " " for ch in str(text))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def low(label):
    """A label inside a sentence: lower-case start, but abbreviations such as CVSS stay as they are."""
    return label[:1].lower() + label[1:] if label[1:2].islower() else label


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def en_date(value):
    """2023-07-14 -> 14 July 2023. Anything else is returned as it is."""
    v = str(value)
    if len(v) == 10 and v[4] == "-" and v[7] == "-" and (v[:4] + v[5:7] + v[8:]).isdigit() and 1 <= int(v[5:7]) <= 12:
        return f"{int(v[8:])} {MONTHS[int(v[5:7]) - 1]} {v[:4]}"
    return v


def name_of(c):
    return FIELD_NAME.get(c["field"]) or f"“{low(c['field_label'])}”"


def same_level(c):
    """Two severity words for one level, such as medium and moderate: a difference in terminology only."""
    if c["field"] != "severity" or c["kind"] not in {"lineage", "plain"} or c["result"] != "different":
        return False
    a, b = (str(p["value"]).strip().lower() for p in (c["panels"][0], c["panels"][-1]))
    return a != b and SEVERITY_LEVEL.get(a, a) == SEVERITY_LEVEL.get(b, b)


def same_base(c):
    """Two CVSS 3 vectors with the same base metrics, written differently: one adds temporal or environmental parts. The score that counts does not differ."""
    if c["kind"] not in {"lineage", "plain"} or c["result"] != "different" or "cvss" not in c["field"]:
        return False
    from .audit import cvss_base
    a, b = (cvss_base(p["value"]) for p in (c["panels"][0], c["panels"][-1]))
    return a is not None and a == b


def effective(c):
    """The result that counts: wording-only differences count as the same level."""
    return "equal" if same_level(c) else c["result"]


def group_of(panel):
    return CHANNEL_GROUP.get(panel["channel"])


def who(panel):
    """The organisation behind a panel, without the note on which copy was read."""
    name = panel["publisher"]
    return name if panel["channel"] == "github-issue" or " (" not in name else name[:name.index(" (")]


def stated_severity(c):
    """(before, after, "lowered" or "raised") when a description now states another severity about itself. A text that
    names more than one level is not guessed at."""
    if c["kind"] != "revision" or c["field"] != "details_sha" or not all(p["value_present"] for p in c["panels"]):
        return None
    found = [{(m[1].lower(), m[2] or "") for m in STATED.finditer(str(p["value"]))} for p in (c["panels"][0], c["panels"][-1])]
    if any(len(x) != 1 for x in found):
        return None
    (old, old_score), (new, new_score) = (next(iter(x)) for x in found)
    rank = [LEVELS.index(SEVERITY_LEVEL.get(x, x)) for x in (old, new)]
    if rank[0] == rank[1]:
        return None
    show = [f"{level.capitalize()}{f' ({score})' if score else ''}" for level, score in ((old, old_score), (new, new_score))]
    return (*show, "lowered" if rank[1] < rank[0] else "raised")


def taken_back(c):
    """A source took its record back: off the list of exploited vulnerabilities, withdrawn or rejected."""
    if c["kind"] != "revision":
        return False
    value = str(c["panels"][-1]["value"]) if c["panels"][-1]["value_present"] else ""
    return (c["field"] == "listed" and value == "false" or c["field"] == "withdrawn_at" and value not in {"", "null", "absent", "empty"}
            or c["field"] == "state" and value.upper() == "REJECTED")


def statement(c):
    """One sentence that says what this comparison shows, and nothing more."""
    panels, rec, name = c["panels"], c["record"], name_of(c)
    # Two copies of one organisation keep their full names, or the sentence would name the same party twice.
    full = who(panels[0]) == who(panels[-1]) and c["kind"] != "revision"
    a, b = ({**p, "publisher": p["publisher"] if full else who(p)} for p in (panels[0], panels[-1]))
    short = all(len(p["value"]) <= 70 for p in (a, b))
    va, vb = en_date(a["value"]), en_date(b["value"])
    kind, result = c["kind"], c["result"]
    if kind == "revision":
        if c["field"] == "listed":
            text = f"{rec} is {'no longer' if b['value'] == 'false' else 'now'} listed in {a['publisher']}."
        elif c["field"] == "withdrawn_at" and taken_back(c):
            text = f"{a['publisher']} withdrew {rec} on {en_date(b['value'][:10])}."
        elif c["field"] == "state" and taken_back(c):
            text = f"{a['publisher']} rejected {rec}."
        elif found := stated_severity(c):
            text = f"{a['publisher']} {found[2]} the severity in the description of {rec} from {found[0]} to {found[1]}."
        elif whitespace_only(c):
            text = f"{a['publisher']} changed only the spacing in {name} of {rec}."
        elif short and a["value_present"] and b["value_present"]:
            text = f"{a['publisher']} changed {name} of {rec} from {va} to {vb}."
        else:
            text = f"{a['publisher']} changed {name} of {rec}."
    elif kind == "plain" and result == "not_directly_comparable":
        text = (f"{a['publisher']} and {b['publisher']} score {rec} with different CVSS versions, so the values cannot be compared"
                + (f": {va} at {a['publisher']}, {vb} at {b['publisher']}." if short else "."))
    elif kind in {"lineage", "plain"}:
        if same_level(c):
            text = (f"{a['publisher']} and {b['publisher']} use different terms for the same severity level of {rec}: "
                    f"{va} and {vb}.")
        elif result == "equal":
            text = f"{a['publisher']} and {b['publisher']} show the same value for {name} of {rec}" + (f": {va}." if short else ".")
        else:
            text = (f"{a['publisher']} and {b['publisher']} show different values for {name} of {rec}"
                    + (f": {va} at {a['publisher']}, {vb} at {b['publisher']}." if short else "."))
    elif kind == "mention":
        an = c.get("analysis") or {}
        old, new = en_date(an.get("old_value", "")), en_date(an.get("new_value", ""))
        text = {"earlier_value_shown": f"{b['publisher']} still shows the old remediation due date {old} for {rec}; {a['publisher']} now lists {new}.",
                "new_value_shown": f"{b['publisher']} shows the new remediation due date {new} for {rec}.",
                "both_values_shown": f"{b['publisher']} shows both the old remediation due date {old} and the new one {new} for {rec}.",
                }.get(result, f"{b['publisher']} shows neither remediation due date of {rec} ({old} and {new}).")
    else:
        shared = (c.get("analysis") or {}).get("shared_versions") or []
        text = (f"{len(panels)} sources describe the affected versions of {rec}, each in its own format; "
                + (f"all of them name these versions: {', '.join(shared[:6])}." if shared else "no version is named by all of them."))
    return clean(text, 500)


def whitespace_only(c):
    """A revision in which only spaces or line breaks moved. It stays a recorded change, but it is never the news."""
    if c["kind"] != "revision" or not all(p["value_present"] for p in c["panels"]):
        return False
    a, b = (" ".join(str(p["value"]).split()) for p in (c["panels"][0], c["panels"][-1]))
    return a == b


def _rank(c, asked_specific, open_search=False, compared=False):
    kind, result = c["kind"], effective(c)
    if kind == "revision" and (c["field"] == "listed" or taken_back(c)):
        return (-1, 0, False, c["id"])          # a record that joined or left the catalogue, or was taken back, always leads
    two = kind in {"lineage", "plain"} and result != "not_directly_comparable"
    if same_base(c):
        return (2, 4, False, c["id"])           # the same score in another notation never leads
    if two and result == "different":
        n = 0
    elif kind == "mention" and result in DIFFERS:
        n = 1
    elif two:
        n = 2 if asked_specific else 3
    elif kind == "revision":
        n = 3 if asked_specific else 2
    elif kind == "mention":
        n = 4
    else:
        n = 5
    same_house = two and group_of(c["panels"][0]) == group_of(c["panels"][-1])
    # A change or a difference that says something goes before two equal copies, which would hide it. A question that
    # names two sources asks whether they agree, so there "equal" is the answer.
    news = kind == "revision" or (two or kind == "mention") and result in DIFFERS
    weight = (4 if whitespace_only(c) else 0 if stated_severity(c) else
              1 if c["field"] == "details_sha" and news else (1 if open_search else 3) if c["field"] in MINOR else 0 if news or compared else 2)
    return (weight, n, same_house, c["id"])


def trails(comps, scope):
    """At most three comparisons that carry the answer, the one that answers the question first."""
    specific = bool(scope.get("fields") or scope.get("publishers"))
    spread = scope.get("mode") != "identifier"      # an open search shows different records, not three facts of one
    open_search = scope.get("mode") == "inquiry" or (scope.get("mode") == "topic" and not specific)
    asked = sorted((c for c in comps if c["relevant"]), key=lambda c: _rank(c, specific, open_search, len(scope.get("publishers") or []) >= 2))
    out, seen = [], set()
    for c in asked:
        key = c["record"] if spread else (c["record"], c["field"], c["kind"] == "revision")
        if key in seen:
            continue
        seen.add(key)
        out.append(c)
        if len(out) == 3:
            break
    return out


def _relation(c, scope):
    kind, rel = c["kind"], c["relation"]
    if kind == "lineage" and rel["directed"]:
        named = scope.get("publishers") or []
        groups = [GROUP_LABEL.get(group_of(p)) for p in (c["panels"][0], c["panels"][-1])]
        if scope.get("directed") and len(named) >= 2 and groups == [named[1], named[0]]:
            return "documented_reverse", clean(f"Documented in the opposite direction: {rel['label']}.", 300), rel["documentation"]
        return "documented", clean(rel["label"] + ".", 300), rel["documentation"]
    if kind == "revision":
        return "same_record", f"Two versions of the same record at {who(c['panels'][0])}.", None
    return "observed_only", OBSERVED_ONLY, None


def _sentence(top, asked):
    if top["kind"] != "mention":
        return top["statement"]
    same = [c for c in asked if c["kind"] == "mention" and c["record"] == top["record"]]
    stale = [c for c in same if c["result"] == "earlier_value_shown"]
    if len(same) < 2 or not stale:
        return top["statement"]
    an = top.get("analysis") or {}
    return clean(f"{len(stale)} of the {len(same)} GitHub issues checked still {'shows' if len(stale) == 1 else 'show'} the old "
                 f"remediation due date {en_date(an.get('old_value', ''))} for {top['record']}; {who(top['panels'][0])} now lists "
                 f"{en_date(an.get('new_value', ''))}.", 500)


def conclude(finding, comps, removed):
    """The answer to the question, the evidence for the relation and what limits both: three separate things."""
    scope, outcome, coverage = finding["scope"], finding["outcome"], finding.get("coverage") or []
    asked = [c for c in comps if c["relevant"]]
    picked = trails(comps, scope)
    limit = []
    loss = "not_claimed"
    if picked:
        top = picked[0]
        sentence = _sentence(top, asked)
        kind, result = top["kind"], effective(top)
        if result == "not_directly_comparable":
            answer = "not_established"
        elif kind in {"lineage", "plain"}:
            answer = "same_value" if result == "equal" else "other_value"
        elif kind == "mention":
            answer = {"earlier_value_shown": "other_value", "both_values_shown": "other_value", "new_value_shown": "same_value"}.get(result, "value_not_found")
        elif kind == "revision":
            answer = "changed"
        else:
            answer = "not_established"
        relation, relation_text, relation_url = _relation(top, scope)
        timing = (top.get("analysis") or {}).get("timing") if kind == "lineage" else None
        if relation == "documented_reverse":
            limit.append("No documented relation exists for the direction you asked about; the values were still compared.")
        if same_base(top):
            limit.append("The base metrics are the same, so the severity does not differ. One source adds temporal or environmental parts.")
        elif same_level(top):
            limit.append("The sources use different terms for the same severity level; this is not a conflicting assessment.")
        elif kind in {"lineage", "plain"} and result == "equal":
            limit.append("This holds for the versions checked.")
        elif kind == "lineage" and timing == "within_expected_refresh":
            loss = "normal_delay"
            limit.append("The downstream copy predates the change, which is within the usual refresh time. Information loss is not shown by this.")
        elif kind == "lineage" and timing in {"persistence_candidate", "differs_after_refresh"}:
            loss = "candidate"
            limit.append(("The downstream copy has gone longer without an update than usual." if timing == "persistence_candidate"
                          else "The downstream copy has a later version date and still shows a different value.")
                         + " This may indicate information loss; the cause is not established.")
        elif kind == "plain" and result == "not_directly_comparable":
            limit.append("Two CVSS versions weigh a vulnerability differently, so neither equal nor different can be said.")
        elif kind in {"lineage", "plain"}:
            limit.append("Why the values differ is not established.")
        elif kind == "mention":
            limit.append("A GitHub issue naming this ID does not prove that its owner takes data from this source.")
        elif kind == "revision":
            limit.append("The source does not state why it made this change.")
        else:
            limit.append("The descriptions are shown side by side and were not judged equal.")
    else:
        relation, relation_text, relation_url = "not_established", "Not established.", None
        what = ", ".join(scope.get("focus") or []) or "your query"
        where = ", ".join(scope.get("identifiers") or [])
        named = set(scope.get("publishers") or [])
        looked = [e for e in coverage if not named or e["publisher"] in named]
        if comps and looked and all(e["state"] == "examined" for e in looked):
            answer = "value_not_found"
            sentence = f"The versions checked hold nothing comparable on {what}{' of ' + where if where else ''}."
        else:
            answer = "not_established"
            sentence = (f"Nothing was established on {what}{' of ' + where if where else ''}." if comps
                        else NO_RESULT.get(outcome, "Nothing could be compared."))
            if not comps and (unknown := no_record(scope, coverage, outcome)):
                sentence = unknown
            if not comps and outcome in {"no_sources", "insufficient_evidence", "no_difference"}:
                limit.append("Finding nothing within the checked scope does not mean nothing is wrong elsewhere.")
    pages = next((e["versions"] // 2 for e in coverage if e["publisher"] == GROUP_LABEL["agent-docs"]), 0)
    if pages:
        # Without this line a run that only found changed agent rules would read as "nothing found".
        text = f"The text changed on {pages} public {'page' if pages == 1 else 'pages'} about AI agents; the open questions show which rules."
        if comps:
            limit.insert(0, text)
        else:
            sentence, limit = text, [x for x in limit if not x.startswith("Finding nothing")]
    gaps = [e for e in coverage if e["state"] in {"partly", "not_examined"}]
    if gaps:
        limit.append("Not everything was checked: " + "; ".join(f"{e['publisher']} ({low(e['detail'])})" for e in gaps[:3]) + ".")
    elif outcome in {"partial", "timeout"}:
        limit.append("The check stopped at its time or request limit; not everything was checked.")
    if removed:
        limit.append(("One comparison" if removed == 1 else f"{removed} comparisons") + " did not match the evidence and "
                     + ("was" if removed == 1 else "were") + " left out.")
    if not finding["final"]:
        limit.append("This is an interim result; the check is still running.")
    ids = scope.get("identifiers") or []
    period = f"{scope['window_hours']} hours" if scope.get("window_hours") else f"{scope['window_days']} days"
    if ids:
        reach = "Checked: " + ", ".join(ids) + "."
    else:
        n = len(scope.get("examined_records") or [])
        reach = (f"Checked: {n} {'record' if n == 1 else 'records'}, searching changes of the last {period}."
                 if n else f"Searched changes of the last {period}.")
    return {"outcome": answer, "relation": relation, "loss": loss, "sentence": clean(sentence, 500),
            "limit": clean(" ".join(limit), 900), "relation_text": relation_text, "relation_url": relation_url,
            "reach": clean(reach, 300), "trails": [c["id"] for c in picked]}


def no_record(scope, coverage, outcome):
    """What to say about a number that no source with records of its own holds. A list such as CISA KEV can answer "not listed";
    that is no record. It never says that the number does not exist."""
    ids = scope.get("identifiers") or []
    states = [e["state"] for e in coverage if e["publisher"] in RECORD_HOLDERS]
    if not ids or outcome not in {"no_sources", "insufficient_evidence"} or "not_found" not in states or {"examined", "partly"} & set(states):
        return None
    who = "None of the sources that answered" if "not_examined" in states else "None of the sources that were checked"
    return f"{who} has a record of {' or '.join(ids)}."


def record_id(panel):
    return "r:" + sha256(f"{panel['channel']}|{panel['record']}|{panel['publisher']}".encode())[:10]


def settle(outcome, comps, final):
    """The run outcome that still holds for the comparisons that are left."""
    if not final or outcome in {"cancelled", "timeout", "in_progress"}:
        return outcome
    if not comps:
        return outcome if outcome in {"no_sources", "rate_limited", "source_unavailable"} else "insufficient_evidence"
    if outcome == "partial":
        return outcome
    results = {effective(c) for c in comps}
    return "completed" if results & (DIFFERS | {"changed"}) else "no_difference" if "equal" in results else "insufficient_evidence"


def lead_with_news(finding):
    """The answer of Nuggets names its first news item, in the order of the news itself. The conclusion stays what it is: the comparison and its limits."""
    if finding["scope"]["mode"] != "nuggets" or not finding.get("fixes"):
        return finding["answer"]
    first = finding["fixes"][0]
    return clean(f"{first['title']} {first['said']}", 1200)


def derive(finding, *, removed=0):
    """Rebuild every derived part of a finding from its comparisons. Returns a new finding."""
    f = dict(finding)
    comps = [{**c, "statement": statement(c)} for c in f["comparisons"]]
    used = {p["evidence_ref"] for c in comps for p in c["panels"] if p["evidence_ref"]}
    used |= {p["evidence_ref"] for c in f.get("external_sources", []) for p in c["panels"]}
    used |= {c["ref"] for c in f.get("inquiry_channels", [])}      # evidence of open questions, checked like the rest
    records, links = {}, {}
    for c in comps:
        ids = []
        for pn in c["panels"]:
            rid = record_id(pn)
            records.setdefault(rid, {"id": rid, "publisher": pn["publisher"], "record": pn["record"], "url": pn["url"]})
            ids.append(rid)
        directed = c["relation"]["directed"]
        for a, b in zip(ids, ids[1:]):
            if a == b:
                continue
            k = (a, b) if directed else tuple(sorted((a, b)))
            # An arrow belongs to the hand-overs that passed, named here; never to two records that merely remain.
            link = links.setdefault(k + (directed,), {"from": k[0], "to": k[1], "directed": directed,
                                                      "label": c["relation"]["label"] if directed else "Compared", "claims": []})
            if c["id"] not in link["claims"]:
                link["claims"].append(c["id"])
    results = [effective(c) for c in comps]
    f["comparisons"] = comps
    f["evidence"] = [e for e in f["evidence"] if e["ref"] in used]
    f["records"], f["links"] = list(records.values()), list(links.values())
    f["counts"] = {**f["counts"], "comparisons": len(comps),
                   "different": sum(r in {"different", "changed", "earlier_value_shown"} for r in results),
                   "equal": sum(r == "equal" for r in results)}
    f["evidence_status"] = ("difference_observed" if set(results) & DIFFERS else "change_observed" if "changed" in results
                            else "equal_in_examined_records" if "equal" in results else "not_directly_comparable" if comps else "none")
    f["outcome"] = settle(f["outcome"], comps, f["final"])
    f["conclusion"] = conclude(f, comps, removed)
    f["answer"] = clean((f["conclusion"]["sentence"] + " " + f["conclusion"]["limit"]).strip(), 1200)
    return f
