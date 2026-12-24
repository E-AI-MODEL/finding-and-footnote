"""Runs the arms of PROTOCOL.md on live public sources and counts what they did. Nothing in the app is changed by it.

    NGBSE_ROOT=<engine at the pin> PYTHONPATH=backend python experiments/capability-trial/trial.py OUT_DIR

Every count is read from the journal of a run, after replay, and from the finding that passed the validator.
"""
import json
import os
import sys
import time
import traceback
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from sil_explorer import use_ngbse
from sil_explorer.interpret import interpret
from sil_explorer.pipeline import INQUIRY_BUDGET, P, SIL, QuestionPipeline, guarded_transport
from sil_explorer.public import build
from sil_explorer.conclude import MINOR
from sil_explorer.validate import validate

ROOT = Path(use_ngbse()[0])
UPSTREAM_CNA = P.load_config(SIL / "sil-config.json")["cna_sources"]
PILOT = SIL / "pilot" / (SIL / "pilot" / "LATEST").read_text().strip()
QUESTIONS = [("discovery", 3), ("discovery-30", 30), ("cve-2026-138442", "CVE-2026-138442"), ("cve-2026-82802", "CVE-2026-82802"),
             ("cve-2025-39965", "CVE-2025-39965"), ("lodash", "lodash")]
RULED_OUT = ("ordinary route", "chose another value", "may hold the reason", "names both sides already", "name both sides already")


NO_TIME_LIMIT = 4 * 3600
WAIT, TRIES = 90, 25


class Shared:
    """Every arm that asks for exactly the same gets the same answer. A refusal is waited out and never shared."""
    def __init__(self):
        self.kept, self.n = {}, Counter()
        token = os.environ.get("GITHUB_TOKEN", "").strip()
        self.auth = ("Authorization", "Bearer " + token) if token else None

    def __call__(self, method, host, path, *, params=(), accept=None, auth=None, **kw):
        key = json.dumps([method, host, path, [list(map(str, x)) for x in params], sorted(accept or [])])
        if key in self.kept:
            self.n["shared"] += 1
            return self.kept[key]
        for attempt in range(TRIES):
            reply = guarded_transport(method, host, path, params=params, accept=accept, auth=auth or (self.auth if host == "api.github.com" else None), **kw)
            if reply.status != "rate_limited":
                break
            self.n["waited:" + host] += 1
            time.sleep(WAIT)
        self.n["fetched"] += 1
        if reply.status in {"observed", "no_result", "unreachable", "blocked", "error"}:
            self.kept[key] = reply
        return reply


SHARED = Shared()
INQUIRY_BUDGET["max_runtime_seconds"] = NO_TIME_LIMIT


class Plain(QuestionPipeline):
    """The app as it is, with one correction that holds for every arm (amendment, point 3)."""
    def _start(self, previous):
        super()._start(previous)
        self.cfg["publisher_repos"] = [*self.cfg["publisher_repos"], "CVEProject/cvelistV5"]


class Connected(Plain):
    """The app's pipeline with the engine's own carry and CNA route switched on. No new technique."""
    carry_from, cna = None, False

    def _start(self, previous):
        super()._start(None)
        if self.cna:
            self.cfg["cna_sources"] = list(UPSTREAM_CNA)
        if self.carry_from:
            self._carry_in(Path(self.carry_from))
        self._save()


def scope_for(text):
    if isinstance(text, str):
        return interpret(text)
    return {**interpret("recent changes"), "mode": "inquiry", "keywords": [], "identifiers": [], "window_days": text}


def signature(c):
    return "|".join([c["kind"], c["record"], c["field"], c["result"], *(str(p["value"])[:80] for p in c["panels"])])


def substantive(c):
    return c["result"] not in {"equal", "not_comparable"} and not (c["kind"] == "revision" and c["field"] in MINOR)


def measure(p, finding, seconds):
    state = P.Ledger(p.dir / "journal.sqlite").read()["state"]          # replays and verifies the journal
    asked = {}
    for t in p.trace:
        if t.get("gap"):
            asked.setdefault(t["gap"], []).append(t["status"])
    answered = {g for g, st in asked.items() if set(st) & P.ANSWERED}
    carried = {g for g in state["gaps"] if g.startswith("carried:")}
    chains = (finding or {}).get("chains") or []
    judged = [c for c in chains if any(s["state"] in {"followed", "stopped", "third_value"} for s in c["stations"][1:])]
    out = {
        "stop_reason": p.stop_reason, "seconds": round(seconds), "requests": p.fetcher.requests, "budget": p.cfg["budgets"]["max_requests"],
        "refused": dict(Counter(m["status"] for m in p.fetcher.manifest if m["status"] not in {"observed", "no_result"} and not m.get("cached"))),
        "gaps": len(state["gaps"]), "gap_types": dict(Counter(g["type"] for g in state["gaps"].values())),
        "questions_asked": len(asked), "questions_answered_or_nothing": len(answered),
        "carried_in": len(carried), "carried_asked": len(carried & set(asked)), "carried_answered_or_nothing": len(carried & answered),
        "carry_states": dict(Counter(i["state"] for i in p.carry.values())),
        "carried_steps": [{"question": i["question"][:300], "step": i["step"], "state": i["state"],
                           "statuses": asked.get(i["gap_id"], [])} for i in p.carry.values() if i.get("step")],
        "explanations": [{"about": k, "record": x["record"], "added": x["added"], "version_at": x["version_at"]} for k, v in p.explanations.items() for x in v],
        "chains": [{"title": c["title"], "missing": c["missing"], "phenomena": c["phenomena"],
                    "stations": [[s["function"], s["publisher"], s["state"]] for s in c["stations"]]} for c in chains],
        "chains_judged": sorted(c["title"] for c in judged),
        "ruled_out": sorted(c["title"] for c in chains if c["missing"] and any(x in c["missing"] for x in RULED_OUT)),
        "dismissed": sum(1 for i in p.carry.values() if i["state"] == "expired"),
        "gold": [n["title"] for n in (finding or {}).get("gold") or []],
        "findings": sorted({signature(c) for c in (finding or {}).get("comparisons", []) if substantive(c)}),
        "comparisons": len((finding or {}).get("comparisons", [])),
        "validated": finding is not None, "negatives": dict(Counter(n["kind"] for n in p.negatives)),
        "tasks": dict(Counter(f"{t['task']}:{t.get('route') or t.get('provider') or ''}" for t in p.trace)),
        "deferred": sum(len(a.get("deferred") or []) for a in p.agenda),
        "journal_head": P.Ledger(p.dir / "journal.sqlite").read()["head"], "model_log": p.model_log[:2],
    }
    out["candidates"] = sorted({f"{x['about']}<-{x['record']}" for x in out["explanations"]} | set(out["chains_judged"]))
    return out


def one(name, text, arm, out, reference, carry=None, cna=False):
    cls = type("Arm", (Connected,), {"carry_from": carry, "cna": cna}) if carry or cna else Plain
    run_dir = out / f"{name}--{arm}"
    began = time.monotonic()
    print(f"== {name} / {arm}", flush=True)
    try:
        p = cls(scope_for(text), run_dir, reference=reference, transport=SHARED, budgets={"max_runtime_seconds": NO_TIME_LIMIT})
        p.run()
        finding, _ = validate(p.dir, build(p, final=True, run_id="0" * 32), p.cfg["lineage_edges"], final=True)
        row = measure(p, finding, time.monotonic() - began)
        (run_dir / "finding.json").write_text(json.dumps(finding))
    except Exception:  # noqa: BLE001  a run that failed is reported as failed
        row = {"failed": traceback.format_exc()[-1500:]}
    print(json.dumps({k: v for k, v in row.items() if k in {"failed", "stop_reason", "seconds", "requests", "refused", "questions_answered_or_nothing", "carried_in",
                                                            "carried_answered_or_nothing", "candidates", "gold"}}, ensure_ascii=False), flush=True)
    return row


def verdict(a, b):
    if "failed" in a or "failed" in b:
        return {"outcome": "not decided: an arm failed"}
    gain = {"candidates": sorted(set(b["candidates"]) - set(a["candidates"])), "findings": sorted(set(b["findings"]) - set(a["findings"]))}
    miss = {"candidates": sorted(set(a["candidates"]) - set(b["candidates"])), "findings": sorted(set(a["findings"]) - set(b["findings"]))}
    won, lost = any(gain.values()), any(miss.values())
    return {"outcome": "mixed" if won and lost else "better" if won else "worse" if lost else "no difference", "only_in_this_arm": gain, "only_in_A": miss}


def main(out, only=None):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    result = {"reference": datetime.now(timezone.utc).replace(microsecond=0).isoformat(), "cna_sources": UPSTREAM_CNA, "pilot": PILOT.name, "questions": {}}
    reference = datetime.fromisoformat(result["reference"])
    for i, (name, text) in enumerate(q for q in QUESTIONS if not only or q[0] in only):
        rows = {"start": one(name, text, "start", out, reference)}
        start = out / f"{name}--start"
        arms = [("A", None, False), ("B", start, True)]
        for arm, carry, cna in (arms if i % 2 == 0 else arms[::-1]):
            rows[arm] = one(name, text, arm, out, reference, carry, cna)
        if isinstance(text, int):
            rows["B-carry"] = one(name, text, "B-carry", out, reference, start, False)
            rows["B-cna"] = one(name, text, "B-cna", out, reference, None, True)
            rows["B-old"] = one(name, text, "B-old", out, reference, PILOT, False)
        result["questions"][name] = {"arms": rows, "against_A": {arm: verdict(rows["A"], r) for arm, r in rows.items() if arm.startswith("B")}}
        result["answers"] = {**SHARED.n, "signed_in": SHARED.auth is not None}
        (out / "result.json").write_text(json.dumps(result, indent=1, ensure_ascii=False))
    for name, q in result["questions"].items():
        for arm, v in q["against_A"].items():
            print(name, arm, v["outcome"], flush=True)


if __name__ == "__main__":
    main(sys.argv[1], set(sys.argv[2:]))
