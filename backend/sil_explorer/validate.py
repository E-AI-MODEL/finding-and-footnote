"""Server-side validation of a public finding against the journal and the captured bytes.

Nothing here trusts the builder or the pipeline's own summary. A finding is
served only if the strict schema holds and every shown value, comparison
result and relationship can be recomputed from the append-only journal and
the captured source bytes. Comparisons that fail are removed and counted.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from . import use_ngbse
from . import agent_docs as D
from . import carried
from .chain import SAME_LIMITS, same_limits
from . import external_sources as X
from . import effects
from . import fixes
from . import gold
from . import nuggets
from .reading import once_per_file
from . import origin
from . import story
from .inquiry import report as inquiry_report
from .conclude import derive, lead_with_news
from .audit import audit_value, classification, comparison_limit, integrity, outcome_digest, review_block, MAX_VALUE, cvss_base
from .public import (FIELD, REVERSED, REVISION_CHANNELS, SCHEMA_ID, MAX_DISPLAY, MAX_COMPARISONS, PUBLISHER, publications, clean, expand, fragment, sha256, version_tokens)

use_ngbse()
from ngbse.ledger import Ledger  # noqa: E402
import sil_freshness as F  # noqa: E402
import sil_readable  # noqa: E402
import sil_verify  # noqa: E402
import sil_sources as NativeSources  # noqa: E402

PUBLIC_HOSTS = {"github.com", "api.github.com", "raw.githubusercontent.com", "nvd.nist.gov", "services.nvd.nist.gov",
                "www.cve.org", "cveawg.mitre.org", "osv.dev", "api.osv.dev", "api.first.org", "www.cisa.gov",
                "google.github.io", "docs.github.com", "msrc.microsoft.com"} | X.HOSTS
OUTCOMES = {"in_progress", "completed", "partial", "no_sources", "no_difference", "insufficient_evidence",
            "source_unavailable", "rate_limited", "timeout", "cancelled"}
STATUSES = {"difference_observed", "change_observed", "equal_in_examined_records", "not_directly_comparable", "none"}
KINDS = {"revision": {"changed"}, "lineage": {"equal", "different"}, "plain": {"equal", "different", "not_directly_comparable"},
         "mention": {"earlier_value_shown", "new_value_shown", "both_values_shown", "value_not_found"},
         "side_by_side": {"not_directly_comparable"}}
SUBJECTS = {None, "deadline", "instruction", "versions", "severity", "status"}
ROLES = {"revision": ["earlier", "later"], "lineage": ["source", "later"]}

S, N, B = "str", "int", "bool"


def opt(spec):
    return ("opt", spec)


def optional(spec):
    return ("optional", spec)


def text(limit):
    return ("text", limit)


def arr(spec, limit):
    return ("arr", spec, limit)


PANEL = {"role": text(10), "publisher": text(160), "channel": text(40), "record": text(40), "value": text(MAX_DISPLAY),
         "value_present": B, "published_at": opt(text(40)), "effective_at": opt(text(40)), "observed_at": opt(text(40)),
         "url": text(600), "evidence_ref": opt(text(20))}
COMPARISON = {"id": text(20), "kind": text(20), "result": text(30), "field": text(60), "field_label": text(80), "record": text(40),
              "relevant": B, "relation": {"type": text(30), "directed": B, "label": text(120), "documentation": opt(text(300)),
                                          "edge": opt(text(8))},
              "panels": arr(PANEL, 8), "timing": opt(text(300)), "freshness": opt(text(120)), "notes": arr(text(400), 6),
              "analysis": opt(("any", 6000)), "statement": text(500),
              "origin": optional(origin.schema(text, arr)),
              "sil_classification": optional({"observed_difference": B, "suspected_loss_type": opt(text(40)),
                                             "loss_established": B, "evidence_strength": text(20),
                                             "cvss_base_comparison": opt(text(40)), "loss_form": optional(opt(text(40))),
                                             "related_phenomenon": optional(opt(text(40)))})}
CONCLUSION = {"outcome": text(20), "relation": text(20), "loss": text(20), "sentence": text(500), "limit": text(900),
              "relation_text": text(300), "relation_url": opt(text(300)), "reach": text(300), "trails": arr(text(20), 3)}
ANSWERS = {"same_value", "other_value", "changed", "value_not_found", "not_established"}
RELATIONS = {"documented", "documented_reverse", "same_record", "observed_only", "not_established"}
NO_TRANSFER = "A relation between these two sources is not proven here; the values were only compared."
EVIDENCE = {"ref": text(20), "observation": text(40), "publisher": text(160), "record": text(160), "field": text(160),
            "field_label": text(160), "recorded_value": ("raw", 420), "version_at": opt(text(40)), "source_url": text(600),
            "locator": text(900), "sha256": opt(text(64)), "retrieved_at": opt(text(40)), "commit": opt(text(40)),
            "fragment": opt(text(420)),
            "value_full": optional(opt(("raw", MAX_VALUE))), "value_display": optional(text(MAX_DISPLAY)),
            "value_sha256": optional(opt(text(64))), "value_len": optional(opt(N)),
            "truncated_for_display": optional(B), "recovery": optional(text(20))}
FINDING = {"schema": text(40), "run_id": text(40), "final": B, "origin": text(20), "outcome": text(30), "evidence_status": text(40),
           "observed_at": text(40),
           "scope": {"mode": text(12), "identifiers": arr(text(40), 3), "focus": arr(text(40), 5), "keywords": arr(text(40), 3),
                     "examined_records": arr(text(40), 2048), "window_days": N, "window_hours": optional(N), "fields": arr(text(20), 5),
                     "publishers": arr(text(40), 15), "directed": B, "records": arr(text(40), 8), "matched": N},
           "answer": text(1200), "conclusion": opt(CONCLUSION), "comparisons": arr(COMPARISON, MAX_COMPARISONS),
           "coverage": arr({"publisher": text(40), "state": text(20), "versions": N, "detail": text(200)}, 24),
           "records": arr({"id": text(14), "publisher": text(160), "record": text(40), "url": text(600)}, 16384),
           "links": arr({"from": text(14), "to": text(14), "directed": B, "label": text(120), "claims": arr(text(20), MAX_COMPARISONS)}, 16384),
           "sources": arr({"publisher": text(60), "host": text(60), "retrieved": N,
                           "problems": arr({"status": text(30), "count": N}, 8)}, 24),
           "not_established": arr(text(4000), 256),
           "open_questions": arr({"text": text(4000), "record": text(40), "subject": opt(text(20))}, 256), "evidence": arr(EVIDENCE, 2 * MAX_COMPARISONS * 4),
           "integrity": opt({"complete": B, "generated": N, "validated": N, "rejected": N, "retained": N,
                             "evidence_count": N, "omitted_by_safety_limit": N, "omitted_ids": arr(text(20), MAX_COMPARISONS),
                             "omitted_reason": opt(text(30)), "limit": N, "full_values_unavailable": N, "sha256_audit": text(64), "sha256_outcome": optional(text(64)), "engine_commit": optional(text(40)),
                             "verification": {"state": text(20), "journal_ok": opt(B), "captures_ok": opt(B),
                                              "revisions_recomputed": opt(B), "report_reproduced": opt(B)}}),
           "review": opt({"state": text(20), "blindspots": arr({"id": text(80), "record": text(40), "level": text(100),
                              "self_review": B, "independent_validation": B,
                              **{k: arr(text(600), 20) for k in ("level_reasons", "alternative_explanations", "counter_checks", "evidence_limits", "chain_functions")}}, MAX_COMPARISONS),
                          "follow_up_tasks": arr({"text": text(4000), "record": text(40), "subject": opt(text(20))}, 256),
                          "gatekeeper": arr({"round": N, "gap_type": text(60), "decision": text(200), "gaps": N, "tasks": N}, 2048)}),
           "external_sources": arr({"channel": text(40), "publisher": text(160), "record": text(40), "status": text(30),
                                    "detail": text(200), "panels": arr(PANEL, 12)}, 27),
           "nuggets": optional(arr({"kind": text(40), "what": text(120), "status": text(20), "status_reason": text(300), "record": text(40),
                                    "places": arr({"publisher": text(160), "record": text(40), "url": text(600), "sha256": text(64), "version_at": optional(text(10))}, 4096),
                                    "passage": ("raw", nuggets.MAX_PASSAGE), "passage_length": N, "question": text(600), "others": text(600),
                                    "why": text(300), "harmless": text(200), "next": text(600)}, nuggets.MAX_ROWS)),
           **{name: optional(spec) for name, spec in gold.schema(text, arr, opt, N, optional).items()},
           "fixes": optional(fixes.schema(text, arr, opt, B, N)),
           "effects": optional(arr(effects.schema(text, arr, opt, N), 12)),
           "stories": optional(story.schema(text, arr)),
           "publications": optional({"listed_records": N, "read_records": N, "listed_updates": N, "read_updates": N, "cut_off": B, "publications": N,
                                     "followed": arr({"author": text(80), "address": text(600), "records": N, "lead": text(40), "products": arr(text(120), 5),
                                                      "own_product": B, "critical_open": B, "first_at": text(40)}, 8)}),
           "carried": optional(carried.schema(text, arr, opt, N, B)),
           "nugget_scan": optional({"files": N, "found": N, "shown": N, "ordinary": optional(N), "not_read": arr({"url": text(600), "reason": text(200)}, 4096)}),
           "inquiry_channels": optional(arr({"ref": text(20), "channel": text(160)}, 16384)),
           "inquiry": optional({"schema": text(40), "run_id": text(40), "window_days": N, "candidates": N, "evaluated": N,
                               "omitted_by_budget": N, "deferred": arr({"id": text(64), "origin_id": text(100), "subject": opt(text(40)), "question": text(600)}, 16384),
                               "set_aside": optional(arr({"reason": text(200), "count": N}, 24)), "deferred_tasks": arr({"reason": text(300), "subject": text(300)}, 16384), "stop_reason": text(80), "requests": N, "request_limit": N, "runtime_limit_seconds": N, "sha256": text(64),
                               "inquiries": arr({"id": text(64), "subject": opt(text(40)), "origin": text(80), "origin_id": text(100),
                                                 "hypothesis": text(600), "open_question": text(600), "next_step": text(600), "expected_evidence": text(80),
                                                 "evidence_status_now": text(80), "loss_form": opt(text(40)), "related_phenomenon": opt(text(40)), "loss_claimed": B, "answer": optional(text(600)),
                                                 "chain_positions": arr(text(3), 17), "fields": arr(text(160), 2048), "basis_ids": arr(text(200), 16384),
                                                 "seed_ids": arr(text(80), 16384), "evidence_refs": arr(text(20), 16384), "comparison_ids": arr(text(20), MAX_COMPARISONS), "status": text(20)}, 2048)}),
           "counts": {"requests": N, "observations": N, "comparisons": N, "different": N, "equal": N, "rounds": N}}


def check_schema(value, spec, path="$"):
    """Strict: exact keys, exact types, bounded sizes. Returns a list of problems."""
    if isinstance(spec, dict):
        if not isinstance(value, dict):
            return [f"{path}: object expected"]
        out = [f"{path}: unexpected key {k}" for k in value if k not in spec] + [f"{path}: missing key {k}" for k in spec if k not in value and not (isinstance(spec[k], tuple) and spec[k][0] == "optional")]
        for k, sub in spec.items():
            if k in value:
                out += check_schema(value[k], sub, f"{path}.{k}")
        return out
    if spec == B:
        return [] if type(value) is bool else [f"{path}: boolean expected"]
    if spec == N:
        return [] if type(value) is int and 0 <= value < 10**9 else [f"{path}: integer expected"]
    kind = spec[0]
    if kind == "optional":
        return check_schema(value, spec[1], path)
    if kind == "raw":
        return [] if isinstance(value, str) and len(value) <= spec[1] else [f"{path}: raw value too large or invalid"]
    if kind == "opt":
        return [] if value is None else check_schema(value, spec[1], path)
    if kind == "text":
        ok = isinstance(value, str) and len(value) <= spec[1] and not any(ch < " " or ch == "\x7f" for ch in value)
        return [] if ok else [f"{path}: text up to {spec[1]} expected"]
    if kind == "arr":
        if not isinstance(value, list) or len(value) > spec[2]:
            return [f"{path}: list up to {spec[2]} expected"]
        return [p for i, item in enumerate(value) for p in check_schema(item, spec[1], f"{path}[{i}]")]
    if kind == "any":
        try:
            return [] if len(json.dumps(value)) <= spec[1] else [f"{path}: too large"]
        except (TypeError, ValueError):
            return [f"{path}: not serialisable"]
    return [f"{path}: unknown spec"]


def url_ok(url):
    try:
        parts = urlsplit(url)
        return parts.scheme == "https" and parts.hostname in PUBLIC_HOSTS and not parts.username and not parts.password and parts.port in {None, 443}
    except ValueError:
        return False


def locator_sha(locator):
    m = re.search(r"#sha256=([0-9a-f]{64})", locator or "")
    return m.group(1) if m else None


STATE = {"documented", "observed", "not_established"}
TRACE = {"schema": text(40), "example": opt(text(20)), "created_at": text(40),
         "inputs": arr({"kind": text(10), "name": text(200), "url": opt(text(600)), "sha256": opt(text(64)), "version_at": opt(text(40)), "status": text(40), "entries": N,
                        "chain": opt({"state": text(10), "line": opt(N), "from_start": B})}, 16),
         "coverage": arr({"id": text(60), "name": text(160), "pages": N, "changed_at": text(40), "policy": N, "start": N, "control": N, "action": N}, 15),
         "sources": arr({"repo": text(140), "pulls": opt(N), "named": N, "likely": N, "commits": opt(N), "commits_named": N}, 16),
         "projects": arr({"repo": text(140), "title": text(160), "url": text(600), "issues": N, "answers": N, "pulls": N, "merged": N, "flag": B, "many": B, "suggested": B, "followed": B}, 200),
         "verdict": opt({"label": text(40), "access": text(300), "access_state": text(20), "agent": text(300), "agent_state": text(20), "both": text(500), "basis": arr(text(40), 10)}),
         "steps": arr({"id": text(40), "stage": text(10), "state": text(20), "at": opt(text(40)), "headline": text(400), "note": text(300), "kind": text(10), "reason": opt(text(20)),
                       "facts": arr({"field": text(20), "label": text(40), "value": ("raw", 2000), "observation": text(40)}, 2000), "source": text(200), "url": opt(text(600)),
                       "place": text(60), "sha256": opt(text(64)), "raw": opt(("raw", 2000)), "questions": arr(text(20), 50)}, 1100),
         "questions": arr({"id": text(20), "missing": text(10), "question": text(500), "why": text(500), "next": text(400), "basis": arr(text(80), 100), "gap": opt(text(80))}, 5000),
         "unplaced": arr({"line": N, "reason": text(300), "raw": ("raw", 2000)}, 1000), "limits": arr(text(1000), 16),
         "journal": {"events": N, "head": text(64), "observations": N}, "sha256": text(64)}


def trace_problems(t):
    """What is wrong with an Agent Trace: its shape, and what its parts say about each other. Mirrors src/lib/sil.trace.ts."""
    out = check_schema(t, TRACE)
    if out:
        return out
    hashes = [t["sha256"], t["journal"]["head"], *(x["sha256"] for x in [*t["inputs"], *t["steps"]] if x["sha256"] is not None)]
    asked, used = {q["id"] for q in t["questions"]}, {q for s in t["steps"] for q in s["questions"]}
    recorded = {f["observation"] for s in t["steps"] for f in s["facts"]}
    unsigned = {k: v for k, v in t.items() if k != "sha256"}
    checks = (
        (t["schema"] == "sil-explorer/agent-trace/v1" and t["example"] in {None, "connector", "eaiwork"}, "unknown schema or example"),
        (bool(t["inputs"]) and all(i["kind"] in {"log", "page", "repo", "record"} and (i["chain"] is None or i["chain"]["state"] in {"intact", "broken"}) for i in t["inputs"]), "unknown input"),
        (all(re.fullmatch(r"[0-9a-f]{64}", h) for h in hashes), "invalid hash"),
        (all(s["stage"] in {"policy", "start", "control", "action"} and s["kind"] in {"policy", "start", "handoff", "control", "action"} and s["state"] in STATE | {"inferred"} for s in t["steps"]), "unknown step or state"),
        (all((s["reason"] in {"not_recorded", "not_observable", "unknown"}) == (s["state"] == "not_established") for s in t["steps"]), "only a step that is not established has a reason"),
        (all((s["at"] is None) == (s["state"] == "not_established") for s in t["steps"]), "a step without a time cannot be observed or documented"),
        (all((s["state"] != "observed" or ((s["raw"] is None) == (s["url"] is not None))) and (s["state"] != "documented" or (s["url"] is not None and (s["facts"] or s["id"].startswith("change-")))) for s in t["steps"]), "a step does not carry the evidence of its state"),
        (all(s["state"] != "inferred" or (s["url"] is not None and s["raw"] is None and s["facts"]) for s in t["steps"]), "a likely step without its traces"),
        (all(x["named"] + x["likely"] <= (x["pulls"] or 0) and x["commits_named"] <= (x["commits"] or 0) for x in t["sources"]), "a source counts more than was read"),
        (all(p["merged"] <= p["pulls"] and p["issues"] + p["pulls"] > 0 and p["url"].startswith(f"https://github.com/{p['repo']}/") for p in t["projects"]), "a project without what was found in it"),
        (sum(p["suggested"] for p in t["projects"]) <= 3 and all(p["flag"] or p["answers"] or p["merged"] for p in t["projects"] if p["suggested"]) and sum(p["followed"] for p in t["projects"]) <= 1, "a suggestion without a visible reason"),
        (all(s["url"] is None or url_ok(s["url"]) for s in t["steps"]), "address outside the approved hosts"),
        (all(q["missing"] in {"scope", "control", "origin"} for q in t["questions"]), "unknown question"),
        (len(asked) == len(t["questions"]) and asked == used and len({s["id"] for s in t["steps"]}) == len(t["steps"]), "steps and questions do not match"),
        (t["verdict"] is None or (t["verdict"]["access_state"] in STATE and t["verdict"]["agent_state"] in STATE and set(t["verdict"]["basis"]) <= recorded), "the verdict does not rest on shown values"),
        (t["sha256"] == sha256(json.dumps(unsigned, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()), "the digest does not match"),
    )
    return [problem for ok, problem in checks if not ok]


class Validator:
    def __init__(self, run_dir, edges):
        self.dir = Path(run_dir)
        self.captures = self.dir / "captures"
        self.edges = {e["id"]: e for e in edges}
        self.snapshot = Ledger(self.dir / "journal.sqlite").read()
        self.observations = self.snapshot["state"]["observations"]  # replays the hash chain
        self._hash_ok = {}

    def capture_ok(self, digest):
        if digest not in self._hash_ok:
            blob = self.captures / f"{digest}.bin"
            self._hash_ok[digest] = bool(digest) and blob.is_file() and sha256(blob.read_bytes()) == digest
        return self._hash_ok[digest]

    def evidence_problem(self, ev):
        obs = self.observations.get(ev["observation"])
        if obs is None:
            return "evidence reference is not in the journal"
        if ev["ref"] != "ev:" + ev["observation"][4:16]:
            return "evidence reference does not match its observation"
        if obs["value"] != ev["recorded_value"] or obs["version_at"] != ev["version_at"]:
            return "evidence value differs from the journal"
        digest = locator_sha(obs["locator"])
        if digest is None or not self.capture_ok(digest):
            return "captured bytes missing or altered"
        if ev["sha256"] != digest or ev["locator"] != clean(obs["locator"], 900):
            return "evidence capture or locator differs from the journal"
        if ev["record"] != obs["record"] or ev["field"] != obs["field"]:
            return "evidence record or field differs from the journal"
        commit = re.search(r";commit=([0-9a-f]{40})", obs["locator"])
        if ev["commit"] != (commit.group(1) if commit else None):
            return "evidence commit differs from the journal"
        if not obs["field"].startswith("issue_") and ev["source_url"] != clean(obs["locator"].split("#sha256=", 1)[0], 600):
            return "evidence source differs from the journal"
        if not url_ok(ev["source_url"]):
            return "source URL outside the approved hosts"
        if ev["record"] in D.WATCH:
            try:
                fields = D.extract(D.WATCH[ev["record"]][0], ev["record"], (self.captures / (digest + ".bin")).read_bytes())
                if not fields or ev["field"] not in fields or NativeSources.compact(fields[ev["field"]]) != ev["recorded_value"]:
                    return "agent page does not reproduce the observed value"
            except (OSError, ValueError, TypeError, KeyError, AttributeError):
                return "agent page could not be re-extracted"
        extra_channel = next((name for name, publisher in X.PUBLISHERS.items() if publisher == ev["publisher"]), None)
        if extra_channel:
            try:
                extracted = X.extract(extra_channel, ev["record"], (self.captures / (digest + ".bin")).read_bytes())
                if (not extracted or ev["field"] not in extracted[0] or
                        NativeSources.compact(extracted[0][ev["field"]]) != ev["recorded_value"] or extracted[2] != ev["version_at"]):
                    return "publisher record does not reproduce the observed value"
            except (OSError, ValueError, TypeError, KeyError, AttributeError):
                return "publisher capture could not be re-extracted"
        return None

    def names_cve(self, ghsa, cve):
        """Whether a recorded observation of the advisory itself names this CVE."""
        return ghsa.startswith("GHSA-") and cve.startswith("CVE-") and any(
            o["record"] == ghsa and o["field"] in {"cve_id", "aliases"} and cve in re.split(r"[,\s]+", o["value"])
            for o in self.observations.values())

    def comparison_problem(self, c, evidence):
        if c["kind"] not in KINDS or c["result"] not in KINDS[c["kind"]]:
            return "unknown comparison kind or result"
        panels = c["panels"]
        if len(panels) < 2:
            return "a comparison needs at least two records"
        for pn in panels:
            if not url_ok(pn["url"]):
                return "panel URL outside the approved hosts"
            if pn["evidence_ref"] is None:
                if pn["value_present"] and c["kind"] != "mention":
                    return "a shown value has no evidence reference"
                continue
            ev = evidence.get(pn["evidence_ref"])
            if ev is None:
                return "panel refers to evidence that is not included"
            if c["kind"] == "mention" and pn["channel"] == "github-issue":
                continue
            if ev["publisher"] != pn["publisher"] or pn["publisher"] != PUBLISHER.get(pn["channel"], pn["channel"]):
                return "panel publisher differs from its evidence"
            if ev["version_at"] != pn["effective_at"]:
                return "panel version date differs from its evidence (reversed or substituted)"
            if ev["fragment"] is not None and ev["fragment"] != fragment(ev["recorded_value"], ev["sha256"], self.captures,
                    channel=pn["channel"], ident=pn["record"], field=ev["field"]):
                return "evidence fragment does not match the identified record and field"
            shown = clean(expand(ev["recorded_value"], ev["sha256"], pn["channel"], pn["record"], ev["field"], self.captures), MAX_DISPLAY)
            if shown != pn["value"] or ev["record"] != pn["record"]:
                return "panel value differs from its evidence"
        rel = c["relation"]
        if c["kind"] in ROLES and [p["role"] for p in panels] != ROLES[c["kind"]]:
            return "panel roles do not fit the comparison kind"
        if rel["directed"] != (c["kind"] in {"revision", "lineage"}):
            return "direction is only allowed for an established relationship"
        if c["kind"] in {"lineage", "plain"} and (len(panels) != 2 or any(p["evidence_ref"] is None for p in panels)):
            return "a two-sided comparison needs two recorded values"
        values = [evidence[p["evidence_ref"]]["recorded_value"] if p["evidence_ref"] else None for p in panels]
        if c["kind"] == "revision":
            a, b = panels
            if rel["type"] != "same_record" or a["channel"] != b["channel"] or a["record"] != b["record"]:
                return "a revision compares two versions of one record"
            if any(evidence[p["evidence_ref"]]["field"] != c["field"] for p in panels if p["evidence_ref"]):
                return "revision field differs from its evidence"
            if values[0] == values[1]:
                return "revision without a changed value"
            try:
                if F.parse(a["effective_at"]) > F.parse(b["effective_at"]):
                    return "version order is reversed"
            except (ValueError, TypeError):
                return "a version in a revision is undated"
            if a["effective_at"] is None or b["effective_at"] is None:
                return "a version in a revision is undated"
        elif c["kind"] == "lineage":
            edge = self.edges.get(rel["edge"])
            if (values[0] == values[1]) != (c["result"] == "equal"):
                return "equal/different does not match the recorded values"
            if c["result"] == "equal" and c["timing"] is not None:
                return "timing statement on equal values"
            # From here on only the hand-over claim is checked. If it fails, the two values may still be shown
            # side by side, without an arrow (see downgrade()).
            if (rel["type"] != "documented_lineage" or edge is None or not edge.get("documentation")
                    or rel["documentation"] != edge["documentation"]):
                return "direction without a documented lineage edge"
            # Edges in REVERSED are shown with the publisher's own site first; they carry no timing claim.
            ends = [edge["upstream"], edge["downstream"]]
            flipped = rel["edge"] in REVERSED
            if [p["channel"] for p in panels] != (ends[::-1] if flipped else ends):
                return "records do not match the documented lineage edge"
            if flipped and (c["timing"] is not None or c["analysis"] is not None):
                return "timing statement on an edge shown in reading order"
            pair = [evidence[p["evidence_ref"]]["field"] for p in (panels[::-1] if flipped else panels)]
            if not any(pair == ([f, f] if isinstance(f, str) else list(f)) for f in edge["fields"]):
                return "fields do not match the documented lineage edge"
            a, b = (p["record"] for p in panels)
            if a != b:
                alias, cve = (a, b) if a.startswith("GHSA-") else (b, a)
                if not self.names_cve(alias, cve):
                    return "a hand-over compares one record with itself"
        elif c["kind"] == "side_by_side" and SAME_LIMITS in c["notes"]:
            told = {ev["field"]: expand(ev["recorded_value"], ev["sha256"], p["channel"], p["record"], ev["field"], self.captures) for p in panels if (ev := evidence.get(p["evidence_ref"]))}
            if not same_limits(told.get("cna_affected"), told.get("cpe_ranges")):
                return "the two version lists do not name the same limits"
        elif c["kind"] == "plain":
            fa, fb = (evidence[p["evidence_ref"]] for p in panels)
            if rel["type"] != "compared" or c["timing"] is not None:
                return "a plain comparison carries no relationship or timing claim"
            cvss_a, cvss_b = cvss_base(fa["recorded_value"]), cvss_base(fb["recorded_value"])
            external_cvss = (panels[0]["channel"] == "euvd" and panels[1]["channel"] == "nvd-api" and
                             fa["field"] == "cvss_v3_vector" and fb["field"].endswith("_vector") and "cvss31" in fb["field"] and
                             cvss_a is not None and cvss_b is not None)
            alias_cvss = (panels[0]["channel"] in {"advisory-db-git", "github-api"} and panels[1]["channel"] == "cve-services" and
                          fa["field"] == "cvss_v3_vector" and fb["field"] == "cna_cvssv3_1_vector" and c["record"] == panels[1]["record"] and
                          cvss_a is not None and cvss_b is not None and
                          self.names_cve(panels[0]["record"], panels[1]["record"]))
            if (panels[0]["record"] != panels[1]["record"] and not alias_cvss) or (not external_cvss and not alias_cvss and FIELD.get(fa["field"], fa["field"]) != FIELD.get(fb["field"], fb["field"])):
                return "a comparison needs the same record and the same field on both sides"
            versions_differ = (external_cvss or alias_cvss) and cvss_a[0] != cvss_b[0]
            if versions_differ != (c["result"] == "not_directly_comparable"):
                return "a score is only called not comparable when the CVSS versions differ"
            if (values[0] == values[1]) != (c["result"] == "equal"):
                return "equal/different does not match the recorded values"
        elif c["kind"] == "mention":
            issue = panels[1]
            ev = evidence.get(issue["evidence_ref"]) if issue["evidence_ref"] else None
            if len(panels) != 2 or rel["type"] != "compared" or ev is None or not isinstance(c["analysis"], dict):
                return "mention without issue evidence"
            try:
                doc = json.loads((self.captures / f"{ev['sha256']}.bin").read_bytes())
            except (OSError, ValueError, TypeError):
                return "issue capture unreadable"
            body = (doc.get("title") or "") + "\n" + (doc.get("body") or "")
            if (issue["record"] != c["record"] or ev["record"] != c["record"] or issue["publisher"] != ev["publisher"]
                    or issue["url"] != ev["source_url"] or issue["effective_at"] != ev["version_at"]
                    or c["record"] not in NativeSources.identifiers(body)):
                return "issue evidence does not match the named record"
            cves = {i for i in NativeSources.identifiers(body) if i.startswith("CVE-")}
            if c["record"].startswith("CVE-") and cves != {c["record"]}:
                return "issue evidence does not match the named record"
            old, new = c["analysis"].get("old_value"), c["analysis"].get("new_value")
            if not isinstance(old, str) or not isinstance(new, str) or new != values[0]:
                return "mention values do not match the source record"
            shows_old, shows_new = old in body, new in body
            expect = ("earlier_value_shown" if shows_old and not shows_new else "new_value_shown" if shows_new and not shows_old
                      else "both_values_shown" if shows_old else "value_not_found")
            if expect != c["result"]:
                return "issue text does not show what the comparison states"
        else:
            if rel["type"] != "compared" or not isinstance(c["analysis"], dict):
                return "side-by-side comparison must be non-directional"
            tokens = [set(version_tokens(expand(evidence[p["evidence_ref"]]["recorded_value"],
                                                evidence[p["evidence_ref"]]["sha256"], p["channel"], p["record"],
                                                evidence[p["evidence_ref"]]["field"], self.captures))) for p in panels]
            if sorted(set.intersection(*tokens))[:40] != c["analysis"].get("shared_versions"):
                return "shared version numbers do not match the shown values"
        return None

    def versions(self, c):
        """The recorded version dates of this record on this channel, with the fields each version holds."""
        out, channel = {}, c["panels"][0]["channel"]
        for o in self.observations.values():
            if o["record"] == c["record"] and REVISION_CHANNELS.get(channel, "?") in o["locator"].split("#")[0] and ".csv#" not in o["locator"]:
                out.setdefault(o["version_at"], {})[o["field"]] = o["value"]
        return out

    def earlier_step(self, c):
        dates = sorted(self.versions(c))
        return len(dates) > 2 and c["panels"][1]["effective_at"] != dates[-1]

    def step_problem(self, c):
        """A step between two older versions. Upstream only recomputes the newest one, so the journal decides here."""
        known = self.versions(c)
        dates, a, b = sorted(known), c["panels"][0]["effective_at"], c["panels"][1]["effective_at"]
        if a not in known or b not in known or dates.index(b) != dates.index(a) + 1:
            return "an earlier step needs two versions that follow each other"
        if any(pn["value_present"] != (c["field"] in known[at]) for pn, at in zip(c["panels"], (a, b))):
            return "a value in an earlier step does not match the journal"
        return None

    def revision_problem(self, c, result):
        """Upstream's own recomputation of a revision from the two captured file versions."""
        if result is None:
            return None
        if self.earlier_step(c):
            return self.step_problem(c)
        for cat in result["categories"].values():
            for f in cat:
                if (isinstance(f, dict) and f.get("type") == "source_revision_with_propagation_check" and f.get("identifier") == c["record"]
                        and c["field"] in (f.get("observed_change") or {})):
                    v = sil_readable.recompute(f, sil_readable.Captures(self.dir))
                    if c["field"] in v.get("confirmed", []) or c["field"] in v.get("unmapped", []):
                        return None
                    return "revision not reproduced from the captured versions"
        return "revision is not in the run result"


TRANSFER_PROBLEMS = ("direction without a documented lineage edge", "records do not match the documented lineage edge",
                     "fields do not match the documented lineage edge", "a hand-over compares one record with itself")


def downgrade(c):
    """A hand-over whose relationship did not hold, as a plain comparison: the values stay, the arrow goes."""
    return {**c, "kind": "plain", "timing": None, "analysis": None,
            "relation": {"type": "compared", "directed": False, "label": "Compared", "documentation": None, "edge": None},
            "panels": [{**p, "role": role} for p, role in zip(c["panels"], "ab")],
            "notes": ([n for n in c["notes"] if n != NO_TRANSFER] + [NO_TRANSFER])[:6]}


def validate(run_dir, finding, edges, *, final):
    """Return (finding_or_None, report). The finding has failing comparisons removed."""
    report = {"schema_problems": [], "removed": [], "downgraded": [], "origins_removed": [], "run_checks": None}
    report["schema_problems"] = check_schema(finding, FINDING)
    if (report["schema_problems"] or finding["schema"] != SCHEMA_ID or finding["outcome"] not in OUTCOMES
            or finding["evidence_status"] not in STATUSES or finding["origin"] != "live_research"):
        report["schema_problems"] = report["schema_problems"] or ["enumeration value outside the contract"]
        return None, report
    try:
        v = Validator(run_dir, edges)
    except Exception as exc:  # a journal that does not replay invalidates everything
        report["schema_problems"] = [f"journal does not replay: {type(exc).__name__}"]
        return None, report
    result = None
    verification = {"state": "pending", "journal_ok": None, "captures_ok": None, "revisions_recomputed": None, "report_reproduced": None}
    if final:
        run = sil_verify.verify_run(run_dir)
        report["run_checks"] = {k: run.get(k) for k in ("ok", "journal_events", "head_matches_result", "captures", "report_reproduced")}
        report["run_checks"]["bad_captures"] = len(run.get("bad_captures") or [])
        if not run["ok"]:
            report["schema_problems"] = ["run verification failed: " + "; ".join(run["problems"])[:300]]
            return None, report
        result = json.loads((Path(run_dir) / "result.json").read_text())
        verification = {"state": "verified", "journal_ok": bool(run["head_matches_result"]),
                        "captures_ok": not run["bad_captures"],
                        "revisions_recomputed": all(r["status"] == "confirmed" for r in run["revision_findings"]),
                        "report_reproduced": bool(run["report_reproduced"])}
    # An open question may only name a record the journal holds an observation of.
    known = {o["record"] for o in v.observations.values()}
    if any(q["record"] not in known or q["subject"] not in SUBJECTS for q in finding["open_questions"]):
        finding = {**finding, "open_questions": [q for q in finding["open_questions"] if q["record"] in known and q["subject"] in SUBJECTS]}
    if len({c["id"] for c in finding["comparisons"]}) != len(finding["comparisons"]) or len({e["ref"] for e in finding["evidence"]}) != len(finding["evidence"]):
        report["schema_problems"] = ["duplicate comparison or evidence ID"]
        return None, report
    evidence, bad_refs = {}, {}
    for ev in finding["evidence"]:
        problem = v.evidence_problem(ev)
        if problem:
            bad_refs[ev["ref"]] = problem
        else:
            evidence[ev["ref"]] = ev
    external = []
    for row in finding["external_sources"]:
        kept_panels = []
        for pn in row["panels"]:
            ev = evidence.get(pn["evidence_ref"])
            try:
                extracted = X.extract(row["channel"], row["record"], (v.captures / (ev["sha256"] + ".bin")).read_bytes())
                field = extracted[0][ev["field"]]
                if (pn["record"] == row["record"] == ev["record"] and pn["channel"] == row["channel"]
                    and pn["publisher"] == row["publisher"] == X.PUBLISHERS[row["channel"]] == ev["publisher"]
                    and ev["version_at"] == pn["effective_at"] == extracted[2]
                    and NativeSources.compact(field) == ev["recorded_value"] and url_ok(pn["url"])):
                    kept_panels.append(pn)
            except (TypeError, KeyError, ValueError, OSError, AttributeError):
                continue
        if row["panels"] and len(kept_panels) != len(row["panels"]):
            row = {**row, "status": "validation_failed", "detail": "Source record did not match captured evidence"}
        external.append({**row, "panels": kept_panels})
    finding = {**finding, "external_sources": external}
    kept = []
    for c in finding["comparisons"]:
        problem = next((bad_refs[p["evidence_ref"]] for p in c["panels"] if p["evidence_ref"] in bad_refs), None)
        problem = problem or v.comparison_problem(c, evidence)
        if problem in TRANSFER_PROBLEMS:
            plain = downgrade(c)
            if v.comparison_problem(plain, evidence) is None:
                report["downgraded"].append({"id": c["id"], "problem": problem})
                kept.append(plain)
                continue
        if not problem and c["kind"] == "revision":
            problem = v.revision_problem(c, result)
        if not problem and "origin" in c and (wrong := origin.problem(v, c, evidence)):
            # The change itself stands; only the statement about where it may come from goes.
            report["origins_removed"].append({"id": c["id"], "problem": wrong})
            c = {k: x for k, x in c.items() if k != "origin"}
        if problem:
            report["removed"].append({"id": c["id"], "kind": c["kind"], "problem": problem})
        else:
            kept.append(c)
    if report["removed"]:
        finding = {**finding, "not_established": (finding["not_established"] + [
            ("One comparison is" if len(report["removed"]) == 1 else f"{len(report['removed'])} comparisons are")
            + " not shown: " + ("it" if len(report["removed"]) == 1 else "they") + " did not match the evidence."])[:256]}
    # Whatever the builder wrote is replaced: answer, arrows, counts and status are rebuilt from what passed.
    limit = comparison_limit()
    generated = len(finding["comparisons"])
    # Preserve the evidence of every validated candidate, including candidates beyond the safety cap.
    channels = {p["evidence_ref"]: p["channel"] for c in kept for p in c["panels"] if p["evidence_ref"]}
    channels.update({p["evidence_ref"]: p["channel"] for row in external for p in row["panels"]})
    if final:
        for extra in finding.get("inquiry_channels", []):
            ev = evidence.get(extra["ref"])
            ch = extra["channel"]
            if ev and ev["publisher"] == PUBLISHER.get(ch, ch) and (ev["fragment"] is None or ev["fragment"] == fragment(ev["recorded_value"], ev["sha256"], v.captures, channel=ch, ident=ev["record"], field=ev["field"])):
                channels.setdefault(ev["ref"], ch)
    finding.pop("inquiry_channels", None)
    all_evidence = [e for e in finding["evidence"] if e["ref"] in channels]
    omitted = kept[limit:]
    kept = kept[:limit]
    if omitted:
        finding = {**finding, "not_established": (finding["not_established"][:255] + [
            f"{len(omitted)} validated comparisons omitted by the safety limit; their evidence is retained."])}
        if finding["final"]:
            finding["outcome"] = "partial"
    finding = derive({**finding, "comparisons": kept}, removed=len(report["removed"]))
    c = finding["conclusion"]
    if check_schema(finding, FINDING) or c["outcome"] not in ANSWERS or c["relation"] not in RELATIONS:
        return None, report
    enriched = []
    for e in all_evidence:
        value = expand(e["recorded_value"], e["sha256"], channels[e["ref"]], e["record"], e["field"], v.captures)
        enriched.append({**e, **audit_value(e["recorded_value"], value, e["field"], MAX_DISPLAY)})
    audit_evidence = {e["ref"]: e for e in enriched}
    comparisons = [{**c, "sil_classification": classification(c, audit_evidence, result)} for c in finding["comparisons"]]
    finding["comparisons"], finding["evidence"] = comparisons, enriched
    finding["integrity"] = integrity(comparisons, enriched, generated=generated, rejected=len(report["removed"]),
                                     omitted=omitted, limit=limit, verification=verification)
    finding["review"] = review_block(result, finding["open_questions"])
    finding.pop("inquiry", None)
    # Read again from the captured files, never taken over from the builder. Also while the run
    # is still going: a high alert should not wait for the end.
    finding.pop("nuggets", None)
    finding.pop("nugget_scan", None)
    rows, finding["nugget_scan"] = nuggets.report(run_dir, once_per_file(v.snapshot["state"]))
    if rows:
        # An address outside the source list is no link, but the find stays.
        finding["nuggets"] = [{**row, "places": [{**p, "url": p["url"] if url_ok(p["url"]) else ""} for p in row["places"]]} for row in rows]
    # Taken from the verified run itself, whose check rebuilds the publications from the captured commits.
    finding.pop("publications", None)
    if result and (told := publications(result.get("publications"))):
        finding["publications"] = told
    finding.pop("carried", None)
    if final and (told := carried.report(run_dir, result)):
        finding["carried"] = told
    gold.attach(finding, v.snapshot["state"], comparisons, v.captures, result, url_ok)
    finding.pop("fixes", None)
    if (final or finding["scope"]["mode"] == "nuggets") and (news := fixes.report(v.snapshot["state"], v.captures, finding["scope"]["identifiers"])):
        finding["fixes"] = [{**r, **{k: [{**x, "url": x["url"] if url_ok(x["url"]) else ""} for x in r[k]] for k in ("steps", "confirmed", "behind")}} for r in news]
    finding["answer"] = lead_with_news(finding)
    finding.pop("effects", None)
    if told := effects.report(v.snapshot["state"], v.captures, [*finding["scope"]["identifiers"], *(n["record"] for n in finding.get("gold") or [])]):
        finding["effects"] = told
    finding.pop("stories", None)
    if result and (told := story.of_run(result, v.snapshot["state"], v.captures)):
        # An address outside the source list is no link, but the step stays.
        finding["stories"] = [{**s, **{k: [{**x, "url": x["url"] if url_ok(x["url"]) else ""} for x in s[k]] for k in ("steps", "places")}} for s in told]
        finding["open_questions"] = story.ask_once(finding["open_questions"], finding["stories"])
        finding["review"]["follow_up_tasks"] = finding["open_questions"]
    if final and finding["scope"]["mode"] == "inquiry":
        finding["inquiry"] = inquiry_report(v.snapshot, result, finding, run_dir)
    finding["integrity"] = outcome_digest(finding)          # last: it covers everything that was derived above
    report["schema_problems"] = check_schema(finding, FINDING)
    return (None if report["schema_problems"] else finding), report
