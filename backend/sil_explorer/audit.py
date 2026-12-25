"""Public audit metadata derived after the evidence validator has run."""
from __future__ import annotations

import json
import os

from . import PINNED_COMMIT
from .conclude import clean, sha256

# The public safety cap is distinct from the validator's input bound.
MAX_CANDIDATES = 2048
DEFAULT_LIMIT = MAX_CANDIDATES
MAX_VALUE = 12_000_000


def comparison_limit():
    try:
        return max(1, min(MAX_CANDIDATES, int(os.environ.get("SIL_MAX_COMPARISONS", DEFAULT_LIMIT))))
    except ValueError:
        return DEFAULT_LIMIT


def full_value(recorded, expanded, field):
    if (field == "details_sha" or str(recorded).startswith("sha256:")) and expanded == recorded:
        return None
    if not isinstance(expanded, str):
        expanded = json.dumps(expanded, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return expanded if len(expanded) <= MAX_VALUE else None


def audit_value(recorded, expanded, field, display_limit):
    full = full_value(recorded, expanded, field)
    display = clean(expanded, display_limit)
    return {"value_full": full, "value_display": display,
            "value_sha256": sha256(full.encode("utf-8")) if full is not None else None,
            "value_len": len(full) if full is not None else None,
            "truncated_for_display": full is not None and display != full,
            "recovery": "complete" if full is not None else "unavailable"}


def cvss_base(value):
    """Only compare complete, version-matched CVSS 3.x base metrics."""
    if not isinstance(value, str):
        return None
    parts = value.split("/")
    if not parts or parts[0] not in {"CVSS:3.0", "CVSS:3.1"}:
        return None
    allowed = {"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC", "C": "NLH", "I": "NLH", "A": "NLH"}
    metrics = {}
    seen = set()
    for part in parts[1:]:
        key, sep, val = part.partition(":")
        if not sep or not val or key in seen:
            return None
        seen.add(key)
        if key in allowed:
            if val not in allowed[key] or len(val) != 1:
                return None
            metrics[key] = val
        elif key not in {"E", "RL", "RC", "CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"}:
            return None
    return (parts[0], metrics) if set(metrics) == set(allowed) else None


def classification(c, evidence, result=None):
    """What kind of difference this can be. The same CVSS base in another notation is a difference in form, never a sign of loss."""
    # A difference alone (including a revision or a non-comparable pair) is not loss.
    timing = (c.get("analysis") or {}).get("timing")
    comparison_result = c["result"]
    observed = comparison_result in {"changed", "different", "earlier_value_shown"}
    field = c["field"]
    suspected = None
    if observed and c["kind"] == "lineage" and timing != "within_expected_refresh":
        if field in {"due_date", "cisa_action_due", "date_added", "cisa_exploit_add"}:
            suspected = "temporal_loss"
        elif field in {"required_action", "cisa_required_action", "notes"}:
            suspected = "instruction_loss"
        elif field in {"affected", "affected_events", "cna_affected", "cpe_ranges"}:
            suspected = "semantic_loss"
        elif field in {"severity", "cwes", "cvss_v3_vector", "cvss_v4_vector", "cna_cvssv3_1_vector", "cna_cvssv3_0_vector", "nvd_cvss31_secondary_vector"}:
            suspected = "representation_divergence"
    if observed and c["kind"] == "plain" and comparison_result == "different":
        suspected = "representation_divergence"
    # Compare base metrics independently of temporal/environmental metrics; never infer loss from syntax.
    cvss = None
    if "cvss" in field and len(c["panels"]) == 2:
        a, b = [cvss_base(evidence.get(p["evidence_ref"], {}).get("value_full")) for p in c["panels"]]
        cvss = "not_directly_comparable" if not a or not b or a[0] != b[0] else "same_base" if a == b else "different_base"
        if cvss != "different_base":
            suspected = None
    # The pinned review calls this loss of currency at representation level only.
    refs = [evidence.get(p["evidence_ref"], {}).get("observation") for p in c["panels"]]
    matched = False
    for entries in (result or {}).get("categories", {}).values():
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            candidates = ([entry] if entry.get("type") == "lineage_difference" else
                          entry.get("downstream", []) if isinstance(entry.get("downstream"), list) else [])
            if any(d.get("observations") == refs and d.get("edge") == c["relation"]["edge"] and
                   d.get("field") == field and d.get("timing") == timing for d in candidates):
                matched = True
    established = bool(matched and suspected == "temporal_loss" and timing == "persistence_candidate" and c["relation"]["directed"])
    return {"observed_difference": observed, "suspected_loss_type": suspected, "loss_established": established,
            "evidence_strength": "observed", "cvss_base_comparison": cvss,
            "loss_form": suspected if suspected in {"temporal_loss", "semantic_loss", "instruction_loss"} else None,
            "related_phenomenon": suspected if suspected in {"representation_divergence", "delivery_gap"} else None}


def review_block(result, questions):
    rows = []
    for category, entries in (result or {}).get("categories", {}).items():
        for item in entries:
            if not isinstance(item, dict):
                continue
            review = item.get("review")
            if not isinstance(review, dict):
                continue
            rows.append({"id": clean(item.get("id"), 80), "record": clean(item.get("identifier"), 40),
                         "level": clean(review.get("level"), 100),
                         "self_review": True, "independent_validation": False,
                         **{key: [clean(v, 600) for v in review.get(key, [])][:20]
                            for key in ("level_reasons", "alternative_explanations", "counter_checks", "evidence_limits", "chain_functions")}})
    decisions = {}
    for entry in (result or {}).get("agenda", []):
        for d in entry.get("gap_decisions", []):
            key = (entry["round"], d["type"], d["decision"])
            a = decisions.setdefault(key, {"round": key[0], "gap_type": clean(key[1], 60), "decision": clean(key[2], 200), "gaps": 0, "tasks": 0})
            a["gaps"] += 1
            a["tasks"] += d["tasks"]
    return {"state": "completed" if result is not None else "pending", "blindspots": rows,
            "follow_up_tasks": questions, "gatekeeper": list(decisions.values())}


def outcome_digest(finding):
    """The audit digest covers the values. This one binds what was concluded from them: the answer, the chains, the nuggets, the
    questions and the review, together with the evidence and the engine that made them. It proves no truth and signs nothing;
    it shows whether an export still says what was said."""
    covered = {k: x for k, x in finding.items() if k not in {"comparisons", "evidence", "integrity"}}
    commit, audit = PINNED_COMMIT, finding["integrity"]
    told = json.dumps({"engine_commit": commit, "finding": covered, "sha256_audit": audit["sha256_audit"], "verification": audit["verification"]}, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return {**audit, "engine_commit": commit, "sha256_outcome": sha256(told.encode())}


def integrity(comparisons, evidence, *, generated, rejected, omitted, limit, verification):
    return {"complete": not omitted, "generated": generated, "validated": len(comparisons) + len(omitted),
            "rejected": rejected, "retained": len(comparisons), "evidence_count": len(evidence),
            "omitted_by_safety_limit": len(omitted), "omitted_ids": [c["id"] for c in omitted],
            "omitted_reason": "safety_limit" if omitted else None, "limit": limit,
            "full_values_unavailable": sum(e["value_full"] is None for e in evidence),
            "sha256_audit": sha256(json.dumps({"comparisons": comparisons, "evidence": evidence},
                                             sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()),
            "verification": verification}
