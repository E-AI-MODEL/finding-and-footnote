"""Read-only projection of the native, verified discovery ledger into research inquiries."""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from .public import not_followed
from .audit import cvss_base
from .conclude import MINOR, clean, effective, same_base, sha256
from . import agent_docs as D
from . import nuggets as N
from .reading import once_per_file
from . import receivers, silence
from . import use_ngbse

use_ngbse()
from ngbse.gaps import detect

LIMIT = 2048      # bounds the report, not the reader: the page folds the list
BUDGET = {"max_requests": 215, "max_runtime_seconds": 360, "max_actions": 160, "max_searches": 16, "publication_reads": 12, "whole_histories": 2}
IDENT = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA-[23456789cfghjmpqrvwx]{4}(?:-[23456789cfghjmpqrvwx]{4}){2})\b")
LOSS_FORMS = {"temporal_loss", "semantic_loss", "instruction_loss"}
RELATED = {"representation_divergence", "delivery_gap"}


# Reading order of the questions: what can change a security decision first, bookkeeping last.
# A changed page about an AI product is ordinary news of its maker; it never stands above a gap between security records.
PRIORITY = {"kev_removal": 0, "silent_gap": 1, "rule_before_list": 2, "rule_waiting": 4, "agent_rule_removed": 6, "agent_hidden_text": 6, **{kind: 4 for kind in N.ORDER}, "nugget_email": 7, "severity_context": 6, "agent_statement_added": 7, "agent_rule_changed": 6, "agent_rule_added": 6, "agent_wording": 7, "source_difference": 1, "changed_meaning": 1, "version_conflict": 2, "temporal_change": 3, "shared_change": 4,
            "new_kev": 5, "new_cve": 4, "epss_spike_no_kev": 5, "recent_nvd_analyzed": 6, "public_reference": 6, "blindspot": 8, "claim_evidence": 9}
# Where a new identifier should appear next, by the origin the native source model gives.
NEW_CVE_HOUSES = {"cve-program": "CVE Program", "nvd": "NVD", "github-advisory-database": "GitHub Advisory Database", "osv": "OSV.dev"}
from sil_meaning import BOOKKEEPING  # noqa: E402
CLUSTER_MIN, CLUSTER_SPAN = 3, timedelta(minutes=15)


def priority(item):
    if item["origin"] == "version_conflict" and item["fields"] and all(f.startswith("nvd_change:") for f in item["fields"]):
        return 8        # several entries of one NVD change log share a time; that is bookkeeping
    minor = bool(item["fields"]) and set(item["fields"]) <= MINOR and item["origin"] == "temporal_change"
    return 7 if minor else PRIORITY.get(item["origin"], 7)


def target_of(reference):
    """Where an added reference points, coarse enough to recognise one batch: host and first two path parts."""
    m = re.match(r"(?:[A-Z]+ )?https?://([^/\s]+)((?:/[^/\s]+){0,2})", reference)
    return m[1] + m[2] if m else None


def shared_changes(finding):
    """Same reference destination or same complete transition on the same channel, within minutes."""
    full = {e["ref"]: e.get("value_full") for e in finding["evidence"]}
    ids = {e["ref"]: e["observation"] for e in finding["evidence"]}
    rows = defaultdict(list)
    for c in finding["comparisons"]:
        if c["kind"] != "revision" or len(c["panels"]) != 2 or not all(p["evidence_ref"] for p in c["panels"]):
            continue
        try:
            a, b = c["panels"]
            when = datetime.fromisoformat(b["effective_at"])
            if not when.tzinfo:
                continue
            if c["field"] != "references":
                if c["field"] not in {"severity", "cwes", "listed", "ransomware_use", "due_date", "required_action"}:
                    continue
                old, new = (full[p["evidence_ref"]] for p in (a, b))
                if not old or not new or old == new or not a.get("channel") or a["channel"] != b.get("channel"):
                    continue
                key = (c["field"], a["channel"], old, new)
                rows[key].append((when, c["record"], [ids[p["evidence_ref"]] for p in c["panels"]]))
                continue
            old, new = (set(json.loads(full[p["evidence_ref"]])) for p in c["panels"])
        except (TypeError, ValueError, KeyError):
            continue
        for where in {t for r in new - old if (t := target_of(r))}:
            rows[("references", where)].append((when, c["record"], [ids[p["evidence_ref"]] for p in c["panels"]]))
    out = []
    for key, found in sorted(rows.items()):
        found.sort(key=lambda r: (r[0], r[1]))
        if len({r[1] for r in found}) >= CLUSTER_MIN and found[-1][0] - found[0][0] <= CLUSTER_SPAN:
            out.append({"field": key[0], "where": key[1], "signature": digest(key), "records": sorted({r[1] for r in found}), "basis": sorted({o for r in found for o in r[2]}),
                        "minutes": max(1, round((found[-1][0] - found[0][0]).total_seconds() / 60))})
    return out


def one_per_record(rows):
    """E-mail addresses in one record are one question. Every address stays a find of its own, with its passage, in the result."""
    groups, out = defaultdict(list), []
    for row in rows:
        if row["kind"] == "nugget_email":
            groups[row["record"], row["places"][0]["publisher"] if row["places"] else ""].append(row)
        else:
            out.append(row)
    for (record, publisher), same in groups.items():
        if len(same) == 1:
            out += same
            continue
        unsure = sum(r["status"] != "likely_harmless" for r in same)
        where = ", ".join(x for x in (publisher, record) if x)
        out.append({**same[0], "print": digest(sorted(r["print"] for r in same)), "basis": sorted({b for r in same for b in r["basis"]}),
                    "question": f"{len(same)} e-mail addresses stand in {where}. Is each of them meant to be public there?",
                    "rationale": f"{len(same) - unsure} of them look like contact or example addresses; for {unsure} that is not clear. Each address stands with its passage under the unusual text of this result."})
    return out


STANDING = {"E": {"H": "that working exploit code is widely available", "F": "that working exploit code exists", "P": "that a proof of concept exists", "U": "that no exploit is known"},
            "RL": {"O": "that an official fix exists", "T": "that there is a temporary fix", "W": "that there is a workaround", "U": "that there is no fix"},
            "RC": {"C": "that the report is confirmed", "R": "that the report is likely but not confirmed", "U": "that the report is not confirmed"}}


def standing(vector):
    """What a CVSS 3 vector says about how things stand now, next to its base metrics. A metric set to X says nothing."""
    parts = dict(p.split(":", 1) for p in str(vector).split("/")[1:] if ":" in p)
    return [said for key, values in STANDING.items() if (said := values.get(parts.get(key)))]


def severity_context(obs):
    """Records whose author says how things stand now, while NVD shows only the same base metrics."""
    latest = {}
    for oid, o in obs.items():
        if o["field"] in {"cna_cvssv3_1_vector", "nvd_cvss31_secondary_vector", "nvd_cvss31_primary_vector"}:
            key = (o["record"], o["field"])
            if key not in latest or str(o["version_at"]) > str(obs[latest[key]]["version_at"]):
                latest[key] = oid
    out = []
    for (record, field), oid in sorted(latest.items()):
        told = standing(obs[oid]["value"]) if field.startswith("cna_") else []
        copies = [c for name in ("nvd_cvss31_secondary_vector", "nvd_cvss31_primary_vector") if (c := latest.get((record, name)))]
        same = [c for c in copies if cvss_base(obs[c]["value"]) and cvss_base(obs[c]["value"]) == cvss_base(obs[oid]["value"])]
        if told and same and not any(standing(obs[c]["value"]) for c in copies):
            out.append({"record": record, "told": told[0] if len(told) == 1 else ", ".join(told[:-1]) + " and " + told[-1], "basis": [oid, *same]})
    return out


def digest(value):
    return sha256(json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode())


def candidates(snapshot, result, finding, run_dir, aside=None):
    """Use actual native gap/seed IDs, not inferred CVE-specific templates.

    Source access failures are open access questions, not evidence of absence.
    A comparison/review may supply a hypothesis, never confirmation by itself.
    """
    state = snapshot["state"]
    obs = state["observations"]
    by_obs = {e["observation"]: e for e in finding["evidence"]}
    comps = defaultdict(list)
    for c in finding["comparisons"]:
        for p in c["panels"]:
            if p["evidence_ref"]:
                comps[p["evidence_ref"]].append(c)
    seeds = defaultdict(list)
    for cid, s in state["seed_candidates"].items():
        if s.get("origin") == "rule":
            seeds[s["gap_id"]].append(cid)
    reviews = defaultdict(list)
    for row in (finding.get("review") or {}).get("blindspots", []):
        reviews[row["record"]].append(row)
    out, aside = {}, Counter() if aside is None else aside
    stories = {record: s for s in finding.get("stories", []) if s["steps"] for record in s["records"]}
    routes = {c["record"]: c for c in finding.get("chains", []) if c["subject"] == "origin" and c["missing"]}
    def add(origin, key, question, expected, basis, record=None, review=None, rationale=None, origin_id=None, suspected=None, answer=None):
        relevant = [obs[b] for b in basis if b in obs]
        records = sorted({o["record"] for o in relevant if IDENT.fullmatch(o["record"])})
        subject = record if record and (IDENT.fullmatch(record) or record in D.WATCH) else (records[0] if len(records) == 1 else None)
        if subject is None:
            found = sorted(set(IDENT.findall(question)))
            subject = found[0] if len(found) == 1 else None
        refs = sorted({by_obs[b]["ref"] for b in basis if b in by_obs})
        linked = {c["id"]: c for ref in refs for c in comps[ref] if c["record"] == subject or subject is None}
        classes = {c["sil_classification"]["suspected_loss_type"] for c in linked.values() if c.get("sil_classification")}
        classes.discard(None)
        fields = sorted({o["field"] for o in relevant})
        # Do not assign a chain position without evidence from the native review.
        rr = [review] if review else reviews.get(subject, [])
        chain = sorted({f for r in rr for f in r.get("chain_functions", []) if re.fullmatch(r"N(?:0[1-9]|1[0-7])", f)})
        signature = digest([origin, key, subject, fields, sorted({digest([state["sources"][o["source_id"]]["reference"], o["record"], o["field"], o["version_at"], o["value"]]) for o in relevant})])
        loss = next(iter(classes & LOSS_FORMS)) if len(classes & LOSS_FORMS) == 1 else None
        related = next(iter(classes & RELATED)) if len(classes & RELATED) == 1 else None
        if origin in N.ORDER or origin in {"source_access", "rule_before_list", "rule_waiting", "severity_context", "new_kev", "new_cve", "epss_spike_no_kev", "public_reference", "recent_nvd_analyzed"}:
            loss = related = None
        loss = suspected or loss
        out[signature] = {"id": signature, "subject": subject, "origin": origin, "origin_id": origin_id or key,
                          "hypothesis": clean(rationale or "The recorded observations leave this question unresolved; no loss is claimed.", 600),
                          "open_question": clean(question, 600), "next_step": clean(expected, 600),
                          "expected_evidence": "documents_compared" if subject else "recorded_source_access",
                          "evidence_status_now": "documents_compared" if linked or record in D.WATCH else "journal_basis_only",
                          "loss_form": loss, "related_phenomenon": related, "loss_claimed": False,
                          "chain_positions": chain, "fields": [clean(f, 160) for f in fields],
                          "basis_ids": sorted(set(basis)), "seed_ids": sorted(seeds.get(origin_id or key, [])),
                          "evidence_refs": refs, "comparison_ids": sorted(linked), "status": "answered" if answer else "open", **({"answer": clean(answer, 600)} if answer else {})}
    groups = shared_changes(finding)
    batched = {record for group in groups if group["field"] == "references" for record in group["records"]}
    for group in groups:
        names = group["records"]
        field = group["field"]
        change = (f"gained a reference to {group['where']}" if field == "references" else
                  f"show the same change to {field.replace('_', ' ')} on {group['where']}")
        add("shared_change", digest([group["where"] if field == "references" else group["signature"], names]),
            f"{len(names)} records {change} within {group['minutes']} minutes. Was this one bulk update?",
            "Compare the publisher's commits for these records and look for one shared change. Records: " + ", ".join(names) + ".",
            group["basis"], rationale="The same kind of change was recorded on several records at nearly the same time. A shared cause has not been established.")
    for c in finding["comparisons"]:
        basis = [e["observation"] for p in c["panels"] for e in finding["evidence"] if e["ref"] == p["evidence_ref"]]
        if c["kind"] == "revision" and c["field"] == "listed" and c["panels"][1]["value"] == "false":
            add("kev_removal", c["id"], f"Why did {c['record']} leave the CISA KEV catalog, and do other sources still show it as listed?",
                "Look for a dated CISA statement, then compare the KEV fields that NVD and public issues still show.", basis, c["record"],
                rationale="A dated removal from the catalog was observed. The reason was not found in the checked sources.")
        elif same_base(c):
            aside["The same base severity in another notation; asked once, as the part that a copy leaves out"] += 1
        elif c["kind"] in {"plain", "lineage"} and effective(c) == "different":
            a, b = c["panels"][0]["publisher"], c["panels"][1]["publisher"]
            add("source_difference", c["id"], f"Why do {a} and {b} show a different {c['field_label']} for {c['record']}?",
                "Check who made each assessment and when; look for a dated correction before calling either value outdated.", basis, c["record"],
                rationale="Two sources state different values. Which one applies is not established.")
    found = N.questions(run_dir, once_per_file(state))
    ordinary = [r for r in found if r["kind"] == "nugget_email" and r["status"] == "likely_harmless"]
    if ordinary:
        aside["An ordinary contact or example address; it stands under the unusual text of this result"] += len(ordinary)
    for row in one_per_record([r for r in found if r not in ordinary]):
        add(row["kind"], row["print"], row["question"], row["next"], row["basis"], row["record"], rationale=row["rationale"])
    for row in severity_context(obs):
        add("severity_context", digest([row["record"], row["told"]]), f"The author of {row['record']} also says {row['told']}. NVD shows the same base severity without that part. Can a reader still find it?",
            "Look whether NVD, or another copy that was read, says the same in another place, such as a link to the fix.", row["basis"], row["record"],
            rationale="Both vectors have the same base metrics, so the base score does not differ. The part that says how things stand now is only in the CVE record. "
                      "Harmless if a reader finds it elsewhere on the same page.")
    gaps = detect(snapshot)
    for row in D.questions(gaps, obs, finding["evidence"]):
        add(row["kind"], digest([row["gap"].topic_key, row["kind"], *([row["part"]] if row.get("part") else [])]), row["question"], row["expected"], row["basis"], row["record"],
            rationale=row["rationale"], origin_id=row["gap"].id, suspected=row["loss"])
    for g in gaps:
        if any(b in obs and obs[b]["record"] in D.WATCH for b in g.basis):
            continue                    # phrased above, with the sentences themselves
        question, rationale = g.question, g.rationale
        if g.type == "claim_evidence":
            # The native question names an internal claim ID; a reader needs the statement itself.
            told = next((state["claims"][b]["statement"] for b in g.basis if b in state["claims"]), None)
            if told and told.startswith(silence.PREFIX):
                continue                # asked below, in the words of its own seed
            if told:
                question = f"Is there evidence for or against this recorded statement: “{clean(told, 380)}”?"
        fields = {obs[b]["field"] for b in g.basis if b in obs}
        about = {obs[b]["record"] for b in g.basis if b in obs}
        if g.type == "temporal_change" and about and about <= batched and fields <= {"references", "references_count"}:
            continue                    # already asked once, for the whole batch
        if g.type == "temporal_change" and fields == {"references_count"}:
            continue                    # the count only repeats the change of the list itself
        if g.type in {"temporal_change", "version_conflict"} and fields and fields <= BOOKKEEPING:
            aside["Only the moment of an edit changed; what was edited has a question of its own"] += 1
            continue
        if g.type == "temporal_change" and len(about) == 1 and fields <= {"cna_affected", "cna_default_status", "state"} and next(iter(about)) in stories:
            aside["Part of one change of what a record says about its versions; asked once for the whole"] += 1
            continue
        if g.type == "claim_evidence" and told and told.startswith("[difference]") and any(same_base(c) and c["record"] in about for c in finding["comparisons"]):
            aside["The same base severity in another notation; asked once, as the part that a copy leaves out"] += 1
            continue
        if g.type == "claim_evidence" and told and told.startswith("[model]"):
            aside["A remark of the method about itself"] += 1
            continue
        route = routes.get(next(iter(about))) if g.type == "temporal_change" and len(about) == 1 and fields == {"references"} else None
        add(g.type, g.topic_key, question, g.expected, g.basis, rationale=rationale, origin_id=g.id, answer=f"{route['title']} {route['missing']}" if route else None)
    for s in {s["id"]: s for s in stories.values()}.values():
        record, several = s["record"], len(s["records"]) > 1
        basis = [oid for oid, o in obs.items() if o["record"] in s["records"] and o["field"] in {"cna_affected", "cna_default_status"} and any(f"#sha256={x['sha256']}" in o["locator"] for x in s["steps"])]
        if several:           # one question for a change in bulk, as with new references
            add("shared_change", s["id"], f"{s['title'].rstrip('.')}. Was this one bulk update?", "Compare the publisher's commits for these records and look for one shared change. Records: " + ", ".join(s["records"][:12]) + ".", basis, rationale=s["means"])
            continue
        add("changed_meaning", s["id"], s["open"][0]["question"], s["open"][0]["how"], basis, record, rationale=s["title"] + " " + s["means"])
    for c in finding.get("chains", []):
        if c["subject"] == "products":
            add("silent_gap", c["id"], c["follow_up"]["question"], c["follow_up"]["next"], sorted({s["observation"] for s in c["stations"] if s["observation"]}), c["record"],
                rationale=c["title"] + " Nothing changed, so no comparison shows it.", origin_id=silence.gap_of(state, c["record"]))
    for c in receivers.chains(state, Path(run_dir) / "captures"):
        if c["ask"]:
            add("rule_before_list" if "used in attacks" in c["ask"][0] else "rule_waiting", c["key"], *c["ask"], sorted({s["observation"] for s in c["stations"] if s["observation"]}), c["record"], rationale=c["title"])
    # Supplemental triggers are observations of captured publisher records, not evidence that a loss occurred.
    start = result["window"]["window_start_utc"][:10]
    end = result["window"]["reference_utc"][:10]
    by_record = defaultdict(list)
    for oid, o in obs.items():
        if IDENT.fullmatch(o["record"]):
            by_record[o["record"]].append((oid, o))
    fresh = {i for a in state["attempts"].values() if str(a["query"]).startswith("Newly published CVE identifiers: ") for i in IDENT.findall(a["query"])}
    for record in sorted(fresh & set(by_record)):
        houses = {NEW_CVE_HOUSES[origin] for _, o in by_record[record] if (origin := str(state["sources"][o["source_id"]]["origin"]).split(":")[0]) in NEW_CVE_HOUSES}
        houses |= {NEW_CVE_HOUSES[origin] for ghsa in {o["record"] for o in obs.values() if o["field"] == "cve_id" and o["value"] == record} for _, o in by_record[ghsa]
                   if (origin := str(state["sources"][o["source_id"]]["origin"]).split(":")[0]) in NEW_CVE_HOUSES}      # an advisory has a number of its own
        waiting = [h for h in NEW_CVE_HOUSES.values() if h not in houses]
        if "CVE Program" not in houses or not waiting:
            continue
        add("new_cve", digest([record, waiting]), f"When do {', '.join(waiting)} carry the newly published {record}, and do they then show the same severity, versions and instructions?",
            "Trace this identifier again after a few days and compare each copy with the CVE record it came from.", [oid for oid, _ in by_record[record]], record,
            rationale="The CVE Program published this identifier in its last update. No record of it was read at the other sources in this run. "
                      "That is normal shortly after publication and is not a delay or a loss.")
    for record, observations in by_record.items():
        # A KEV addition is one event on its own date, even when several captured
        # versions or read routes repeat it. Keep every observation as its basis.
        additions = defaultdict(list)
        for oid, o in observations:
            if o["field"] == "date_added" and start <= str(o["value"])[:10] <= end:
                additions[str(o["value"])[:10]].append(oid)
        for added, basis in sorted(additions.items()):
            add("new_kev", digest([record, added]), "Do downstream records reflect the newly listed KEV entry and its applicable instructions?",
                "Compare dated catalogue and downstream values; allow the documented refresh interval.", basis, record,
                rationale="A dated KEV addition was observed. No downstream delay is inferred.")
        once = {(o["field"], o["value"], o["version_at"]): (oid, o) for oid, o in reversed(observations)}
        for oid, o in once.values():
            if o["field"] == "vuln_status" and o["value"] == "Analyzed" and start <= o["version_at"][:10] <= end:
                add("recent_nvd_analyzed", digest([record, o["version_at"]]), "Did a substantive scope, severity or instruction change accompany the NVD update?",
                    "Compare dated revisions of the original CVE record and NVD; do not assume a propagation direction.", [oid], record,
                    rationale="NVD reports Analyzed on a recently updated record; this alone does not establish a substantive change.")
        scores = sorted([(oid, o) for oid, o in observations if o["field"] == "epss_percentage"], key=lambda x: x[1]["version_at"])
        listed = sorted([(oid, o) for oid, o in observations if o["field"] == "listed"], key=lambda x: x[1]["version_at"])
        if len(scores) >= 2 and listed and listed[-1][1]["value"] == "false" and start <= scores[-1][1]["version_at"][:10] <= end:
            try:
                before, after = float(scores[0][1]["value"]), float(scores[-1][1]["value"])
                if after >= 0.5 and after - before >= 0.1:
                    add("epss_spike_no_kev", digest([record, scores[-1][1]["version_at"]]), "What explains the changed exploitation probability, and what do the dated public records establish?",
                        "Recheck dated probability estimates, advisory metadata and the KEV record; a probability is not observed exploitation.", [scores[0][0], scores[-1][0], listed[-1][0]], record,
                        rationale="A dated EPSS increase and absence in a checked KEV mirror version were observed. Neither establishes exploitation or a missing listing.")
            except (TypeError, ValueError):
                pass
        for ev in finding["evidence"]:
            if ev["record"] != record or ev["field"] != "references" or not ev.get("value_full"):
                continue
            try:
                refs = json.loads(ev["value_full"])
            except (TypeError, ValueError):
                continue
            if isinstance(refs, list) and any(isinstance(ref, str) and ref.split(" ", 1)[0].upper() == "EXPLOIT" for ref in refs):
                add("public_reference", digest([record, ev["publisher"], ev["version_at"]]), "How do the dates of the tagged public reference relate to advisory and catalogue revisions?",
                    "Check dated publication metadata only; a reference label does not demonstrate exploitation.", [ev["observation"]], record,
                    rationale="An original record contains a reference explicitly tagged EXPLOIT; its content was not retrieved.")
        for row in finding.get("external_sources", []):
            if row["record"] == record and row["channel"] in {"exploitdb", "metasploit"} and row["status"] == "observed":
                basis = [e["observation"] for e in finding["evidence"] if e["record"] == record and any(p["evidence_ref"] == e["ref"] for p in row["panels"])]
                if basis:
                    add("public_reference", digest([record, row["channel"]]), "How do the dates in the matching public metadata relate to advisory and catalogue revisions?",
                        "Review only dated metadata and publisher records; do not infer real-world exploitation or download executable content.", basis, record,
                        rationale="The exact CVE appears in a captured public metadata index. No exploitation or missing KEV entry is inferred.")
    for review in (finding.get("review") or {}).get("blindspots", []):
        record = review["record"]
        if record in batched or not review["alternative_explanations"]:
            continue
        if record in stories or record in routes:
            aside["Which explanation fits is part of the question about that change"] += 1
            continue
        basis = [e["observation"] for e in finding["evidence"] if e["record"] == record]
        # One question per record: the alternatives are answers to the same question, not separate questions.
        add("blindspot", digest([record, review["alternative_explanations"]]), f"Which explanation fits the recorded change of {record}?",
            "Check each alternative against dated publisher records and document the counter-observation.", basis, record, review,
            "Alternatives: " + "; ".join(review["alternative_explanations"]) + ".")
    return sorted(out.values(), key=lambda i: (priority(i), not bool(set(i["chain_positions"]) & {"N12", "N13"}),
                  not bool(i["evidence_refs"]), i["origin"], i["id"]))


def report(snapshot, result, finding, run_dir):
    aside = Counter()
    items = candidates(snapshot, result, finding, run_dir, aside)
    # Every candidate remains visible, including those not selected for drafting.
    retained, deferred = items[:LIMIT], items[LIMIT:]
    budgets = result["budgets"]
    deferred_tasks = not_followed(result.get("categories", {}).get("negative_results", []), result.get("agenda", []))
    payload = {"schema": "sil-explorer/inquiry/v1", "run_id": finding["run_id"],
               "window_days": finding["scope"]["window_days"], "candidates": len(items), "evaluated": len(retained),
               "omitted_by_budget": len(deferred), "deferred": [{"id": i["id"], "origin_id": i["origin_id"], "subject": i["subject"], "question": i["open_question"]} for i in deferred],
               "set_aside": [{"reason": k, "count": n} for k, n in sorted(aside.items())],
               "deferred_tasks": deferred_tasks, "stop_reason": clean(result.get("stop_reason") or "finished", 80), "requests": budgets["requests_used"],
               "request_limit": budgets["requests_max"], "runtime_limit_seconds": BUDGET["max_runtime_seconds"],
               "inquiries": retained}
    return {**payload, "sha256": digest(payload)}
