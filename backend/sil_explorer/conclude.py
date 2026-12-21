"""Everything a finding states on top of its comparisons, derived from the comparisons alone.

The headline, the answer sentence, the arrows, the counts and the status are never taken from the
builder as they are: validate.py calls derive() on the comparisons that survived validation, so a
comparison that was removed or lost its hand-over claim cannot leave a sentence or an arrow behind.
Texts are fixed Dutch templates filled with recorded values; no model writes any of it.
"""
from __future__ import annotations

import hashlib

from .interpret import PUBLISHERS

MONTHS = ("januari", "februari", "maart", "april", "mei", "juni", "juli", "augustus", "september", "oktober",
          "november", "december")
CHANNEL_GROUP = {"kev-git": "cisa", "kev-csv": "cisa", "kev-feed": "cisa", "nvd-api": "nvd", "cve-services": "cve",
                 "cvelist-git": "cve", "github-api": "github", "advisory-db-git": "github", "osv-api": "osv",
                 "epss-api": "epss", "github-issue": "issues"}
GROUP_LABEL = {key: label for key, (label, _) in PUBLISHERS.items()}
# Bookkeeping fields: a change here rarely answers a question, so it never leads.
MINOR = {"references", "references_count", "details_sha", "aliases", "cve_id", "notes", "nvd_published_at"}
FIELD_NAME = {"due_date": "de hersteltermijn", "cisa_action_due": "de hersteltermijn", "required_action": "de maatregelen",
              "cisa_required_action": "de maatregelen", "severity": "de ernst", "state": "de status",
              "vuln_status": "de status in NVD", "ransomware_use": "het gebruik bij ransomware",
              "epss_percentage": "de EPSS-score", "cwes": "het soort fout (CWE)",
              "vulnerability_name": "de naam van de kwetsbaarheid", "cisa_vulnerability_name": "de naam van de kwetsbaarheid",
              "date_added": "de datum van opname op de CISA KEV-lijst", "cisa_exploit_add": "de datum van opname op de CISA KEV-lijst"}
DIFFERS = {"different", "earlier_value_shown", "both_values_shown"}
NO_RESULT = {"no_sources": "We vonden geen bronnen bij deze vraag.",
             "insufficient_evidence": "We vonden wel bronnen, maar niets dat te vergelijken is.",
             "rate_limited": "Het is niet gelukt: de bronnen laten even geen nieuwe aanvragen toe.",
             "source_unavailable": "Het is niet gelukt: de bronnen waren niet bereikbaar.",
             "timeout": "De tijd was op voordat we iets konden vergelijken.",
             "cancelled": "Gestopt voordat we iets konden vergelijken.",
             "in_progress": "Nog niets om te tonen."}
OBSERVED_ONLY = "Alleen vergeleken. Dat de ene partij de gegevens van de andere overneemt, is niet aangetoond."


def clean(text, limit):
    text = "".join(ch if ch >= " " and ch != "\x7f" else " " for ch in str(text))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def low(label):
    """A label inside a sentence: lower-case start, but abbreviations such as CVSS stay as they are."""
    return label[:1].lower() + label[1:] if label[1:2].islower() else label


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def nl_date(value):
    """2023-07-14 -> 14 juli 2023. Anything else is returned as it is."""
    v = str(value)
    if len(v) == 10 and v[4] == "-" and v[7] == "-" and (v[:4] + v[5:7] + v[8:]).isdigit() and 1 <= int(v[5:7]) <= 12:
        return f"{int(v[8:])} {MONTHS[int(v[5:7]) - 1]} {v[:4]}"
    return v


def name_of(c):
    return FIELD_NAME.get(c["field"]) or f"“{low(c['field_label'])}”"


def group_of(panel):
    return CHANNEL_GROUP.get(panel["channel"])


def who(panel):
    """The organisation behind a panel, without the note on which copy was read."""
    name = panel["publisher"]
    return name if panel["channel"] == "github-issue" or " (" not in name else name[:name.index(" (")]


def statement(c):
    """One sentence that says what this comparison shows, and nothing more."""
    panels, rec, name = c["panels"], c["record"], name_of(c)
    # Two copies of one organisation keep their full names, or the sentence would name the same party twice.
    full = who(panels[0]) == who(panels[-1]) and c["kind"] != "revision"
    a, b = ({**p, "publisher": p["publisher"] if full else who(p)} for p in (panels[0], panels[-1]))
    short = all(len(p["value"]) <= 70 for p in (a, b))
    va, vb = nl_date(a["value"]), nl_date(b["value"])
    kind, result = c["kind"], c["result"]
    if kind == "revision":
        if c["field"] == "listed":
            text = f"{rec} staat {'niet meer' if b['value'] == 'false' else 'nu'} op de lijst van {a['publisher']}."
        elif short and a["value_present"] and b["value_present"]:
            text = f"{a['publisher']} heeft {name} van {rec} aangepast van {va} naar {vb}."
        else:
            text = f"{a['publisher']} heeft {name} van {rec} aangepast."
    elif kind in {"lineage", "plain"}:
        if result == "equal":
            text = f"{a['publisher']} en {b['publisher']} tonen voor {rec} dezelfde waarde voor {name}" + (f": {va}." if short else ".")
        else:
            text = (f"{a['publisher']} en {b['publisher']} tonen voor {rec} een andere waarde voor {name}"
                    + (f": {va} bij {a['publisher']} en {vb} bij {b['publisher']}." if short else "."))
    elif kind == "mention":
        an = c.get("analysis") or {}
        old, new = nl_date(an.get("old_value", "")), nl_date(an.get("new_value", ""))
        text = {"earlier_value_shown": f"{b['publisher']} toont voor {rec} nog de oude hersteltermijn {old}; {a['publisher']} meldt nu {new}.",
                "new_value_shown": f"{b['publisher']} toont voor {rec} de nieuwe hersteltermijn {new}.",
                "both_values_shown": f"{b['publisher']} toont voor {rec} zowel de oude hersteltermijn {old} als de nieuwe {new}.",
                }.get(result, f"In {b['publisher']} staat geen van beide hersteltermijnen van {rec} ({old} en {new}).")
    else:
        shared = (c.get("analysis") or {}).get("shared_versions") or []
        text = (f"{len(panels)} bronnen beschrijven de getroffen versies van {rec} elk op hun eigen manier; "
                + (f"deze versies noemen ze allemaal: {', '.join(shared[:6])}." if shared else "er is geen versie die ze allemaal noemen."))
    return clean(text, 500)


def _rank(c, asked_specific):
    kind, result = c["kind"], c["result"]
    two = kind in {"lineage", "plain"}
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
    return (c["field"] in MINOR, n, same_house, c["id"])


def trails(comps, scope):
    """At most three comparisons that carry the answer, the one that answers the question first."""
    specific = bool(scope.get("fields") or scope.get("publishers"))
    asked = sorted((c for c in comps if c["relevant"]), key=lambda c: _rank(c, specific))
    spread = scope.get("mode") != "identifier"      # an open search shows different records, not three facts of one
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
            return "documented_reverse", clean(f"Gedocumenteerd is de omgekeerde richting: {low(rel['label'])}.", 300), rel["documentation"]
        return "documented", clean(rel["label"] + ".", 300), rel["documentation"]
    if kind == "revision":
        return "same_record", f"Twee versies van dezelfde melding bij {who(c['panels'][0])}.", None
    return "observed_only", OBSERVED_ONLY, None


def _sentence(top, asked):
    if top["kind"] != "mention":
        return top["statement"]
    same = [c for c in asked if c["kind"] == "mention" and c["record"] == top["record"]]
    stale = [c for c in same if c["result"] == "earlier_value_shown"]
    if len(same) < 2 or not stale:
        return top["statement"]
    an = top.get("analysis") or {}
    return clean(f"{len(stale)} van de {len(same)} bekeken GitHub-meldingen {'toont' if len(stale) == 1 else 'tonen'} voor {top['record']} "
                 f"nog de oude hersteltermijn {nl_date(an.get('old_value', ''))}; {who(top['panels'][0])} meldt nu "
                 f"{nl_date(an.get('new_value', ''))}.", 500)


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
        kind, result = top["kind"], top["result"]
        if kind in {"lineage", "plain"}:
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
            limit.append("Voor de richting die je vroeg is geen gedocumenteerde relatie; de waarden zijn wel vergeleken.")
        if kind in {"lineage", "plain"} and result == "equal":
            limit.append("Dit geldt voor de bekeken versies.")
        elif kind == "lineage" and timing == "within_expected_refresh":
            loss = "normal_delay"
            limit.append("De vervolgpublicatie is van vóór de aanpassing; dat past binnen de gebruikelijke tijd voor bijwerken. Informatieverlies is hiermee niet aangetoond.")
        elif kind == "lineage" and timing in {"persistence_candidate", "differs_after_refresh"}:
            loss = "candidate"
            limit.append(("De vervolgpublicatie is langer niet bijgewerkt dan gebruikelijk." if timing == "persistence_candidate"
                          else "De vervolgpublicatie heeft een latere versiedatum en toont toch een andere waarde.")
                         + " Dat kan op informatieverlies wijzen; de oorzaak is niet vastgesteld.")
        elif kind in {"lineage", "plain"}:
            limit.append("Waarom de waarden verschillen, is niet vastgesteld.")
        elif kind == "mention":
            limit.append("Dat een GitHub-melding dit nummer noemt, bewijst niet dat die partij de gegevens van deze bron haalt.")
        elif kind == "revision":
            limit.append("Waarom de bron dit heeft aangepast, staat er niet bij.")
        else:
            limit.append("De beschrijvingen zijn naast elkaar gezet en niet als gelijk beoordeeld.")
    else:
        relation, relation_text, relation_url = "not_established", "Niet vastgesteld.", None
        what = ", ".join(scope.get("focus") or []) or "je vraag"
        where = ", ".join(scope.get("identifiers") or [])
        named = set(scope.get("publishers") or [])
        looked = [e for e in coverage if not named or e["publisher"] in named]
        if comps and looked and all(e["state"] == "examined" for e in looked):
            answer = "value_not_found"
            sentence = f"Over {what}{' van ' + where if where else ''} staat in de bekeken versies niets dat te vergelijken is."
        else:
            answer = "not_established"
            sentence = (f"Over {what}{' van ' + where if where else ''} is niets vastgesteld." if comps
                        else NO_RESULT.get(outcome, "We konden niets vergelijken."))
            if not comps and outcome in {"no_sources", "insufficient_evidence", "no_difference"}:
                limit.append("Dat er binnen het bekeken bereik niets is gevonden, betekent niet dat er elders niets aan de hand is.")
    gaps = [e for e in coverage if e["state"] in {"partly", "not_examined"}]
    if gaps:
        limit.append("Niet alles is bekeken: " + "; ".join(f"{e['publisher']} ({low(e['detail'])})" for e in gaps[:3]) + ".")
    elif outcome in {"partial", "timeout"}:
        limit.append("Er is gestopt bij de grens voor tijd of aantal aanvragen; niet alles is bekeken.")
    if removed:
        limit.append(("Eén vergelijking klopte" if removed == 1 else f"{removed} vergelijkingen klopten") + " niet met het bewijs en "
                     + ("is" if removed == 1 else "zijn") + " weggelaten.")
    if not finding["final"]:
        limit.append("Dit is een tussenstand; de controle loopt nog.")
    ids = scope.get("identifiers") or []
    if ids:
        reach = "Bekeken: " + ", ".join(ids) + "."
    else:
        n = len(scope.get("examined_records") or [])
        reach = (f"Bekeken: {n} {'melding' if n == 1 else 'meldingen'}, gezocht in wijzigingen van de afgelopen {scope['window_days']} dagen."
                 if n else f"Gezocht in wijzigingen van de afgelopen {scope['window_days']} dagen.")
    return {"outcome": answer, "relation": relation, "loss": loss, "sentence": clean(sentence, 500),
            "limit": clean(" ".join(limit), 900), "relation_text": relation_text, "relation_url": relation_url,
            "reach": clean(reach, 300), "trails": [c["id"] for c in picked]}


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
    results = {c["result"] for c in comps}
    return "completed" if results & (DIFFERS | {"changed"}) else "no_difference" if "equal" in results else "insufficient_evidence"


def derive(finding, *, removed=0):
    """Rebuild every derived part of a finding from its comparisons. Returns a new finding."""
    f = dict(finding)
    comps = [{**c, "statement": statement(c)} for c in f["comparisons"]]
    used = {p["evidence_ref"] for c in comps for p in c["panels"] if p["evidence_ref"]}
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
                                                      "label": c["relation"]["label"] if directed else "Vergeleken", "claims": []})
            if c["id"] not in link["claims"]:
                link["claims"].append(c["id"])
    results = [c["result"] for c in comps]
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
