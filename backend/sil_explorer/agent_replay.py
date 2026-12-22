"""Read-only, local Agent Discovery replay on pinned publisher documents.

The native NGBSE document ledger and lexical search are unchanged. The
condition check is a reviewed application rule, not a native SIL classifier.
This command is not routed through the browser or the public API.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

from . import PINNED_COMMIT, use_ngbse

PUBLISHER = "GitHub"
AGENT = "GitHub Copilot cloud agent"
REPO = "https://github.com/github/docs"
PARENT = "5f69fed314ec458c63ed27a1ff087896da99e54b"
MIGRATION = "c8ff1849a51e60b7f6503e9046f550715008ff30"
OLD_ROUTE = "/copilot/responsible-use/copilot-cloud-agent"
MIGRATION_URL = f"{REPO}/commit/{MIGRATION}"
SOURCES = {
    "before": (PARENT, "copilot-cloud-agent.md", "4f232495f8635ec6a39ceb0072fac0a8fd179688"),
    "after": (MIGRATION, "agents.md", "390fe9c8de8e84330e0817a63224bda55f198214"),
}
TOPIC_QUERY = "agent task review planning research integrations approval restrictions before after"
CONDITION_QUERY = "Azure Boards Jira Linear only support creating a pull request directly"
CONDITION = "Jira and Linear create a pull request directly rather than offering a separate pre-pull-request planning and iteration step."
LIMIT = "Document representations only. No runtime behavior, changed permissions, or control failure is inferred."
DIRECT_ONLY = re.compile(
    r"\bonly\s+support\s+creat(?:e|ing)\s+a\s+pull\s+request\s+directly\b", re.I
)


def source_url(role):
    commit, name, _ = SOURCES[role]
    return f"{REPO}/blob/{commit}/content/copilot/responsible-use/{name}"


def git_blob_id(data):
    # Git object identity, not an assertion of publisher authenticity.
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False).hexdigest()


def read_pinned(path, role):
    with Path(path).open("rb") as stream:
        raw = stream.read(100_001)
    if len(raw) > 100_000 or git_blob_id(raw) != SOURCES[role][2]:
        raise ValueError(f"{role} capture does not match the reviewed Git blob")
    return raw


def _names(text):
    return bool(re.search(r"\bjira\b", text, re.I) and re.search(r"\blinear\b", text, re.I))


def _clause(hits):
    return next((h for h in hits if _names(h["quote"]) and DIRECT_ONLY.search(h["quote"])), None)


def _line(text, offset):
    return text.count("\n", 0, offset) + 1


def _capture(ledger, path, role, *, is_fixture):
    from ngbse.documents import retrieve_local

    ledger.append(role, "source_registered", {
        "publisher": PUBLISHER, "reference": source_url(role),
        "origin": PUBLISHER, "kind": "fixture" if is_fixture else "external",
    })
    receipt = retrieve_local(ledger, role, path, format="text", basis=["run"], allowed_sources=[role])
    if receipt["status"] != "observed":
        raise ValueError(f"{role} snapshot was not captured in full")
    return receipt["document_id"]


def run_replay(before, after, journal, *, fixture=False, documented_migration=True):
    """Run local native searches, then evaluate the case-specific scope rule.

    Fixture mode is reserved for negative/positive controls and never claims
    authentic publisher content. The CLI exposes only pinned replay mode.
    """
    use_ngbse()
    from ngbse.documents import find_passages
    from ngbse.ledger import Ledger

    paths = {"before": Path(before), "after": Path(after)}
    checked = {} if fixture else {role: read_pinned(path, role) for role, path in paths.items()}
    ledger = Ledger.create(journal)
    ledger.append("run", "run_started", {"question": "What changed in the documented scope of the agent?",
                  "scope": "Two GitHub documentation snapshots; no network",
                  "max_calls": 2, "mode": "fixture" if fixture else "unverified"})
    ids = {role: _capture(ledger, path, role, is_fixture=fixture) for role, path in paths.items()}
    captures = ledger.read()["state"]["documents"]
    for role, raw in checked.items():
        if captures[ids[role]]["text"].encode() != raw:
            raise ValueError("The journal capture differs from the checked blob")

    # Broad lexical pass, then a targeted comparison. A ranked hit or miss
    # alone is never taken as evidence of presence or absence.
    broad = {role: find_passages(ledger, did, TOPIC_QUERY, limit=8, persist=True)
             for role, did in ids.items()}
    focused = {role: find_passages(ledger, did, CONDITION_QUERY, limit=12, persist=True)
               for role, did in ids.items()}
    earlier = _clause(focused["before"]["hits"])
    later = _clause(focused["after"]["hits"])
    anchor = next((h for h in focused["after"]["hits"] if _names(h["quote"])), None)
    new_text = captures[ids["after"]]["text"]
    front_matter = new_text.split("\n---", 1)[0] if new_text.startswith("---\n") else ""
    redirect = bool(re.search(rf"(?m)^\s*-\s+{re.escape(OLD_ROUTE)}\s*$", front_matter))
    handoff = bool(documented_migration and redirect)
    if handoff:
        ledger.append("doc-migration", "source_registered", {
            "publisher": PUBLISHER, "reference": MIGRATION_URL,
            "origin": PUBLISHER, "kind": "fixture" if fixture else "external",
        })
    if not earlier or not anchor:
        outcome = "insufficient_evidence"
    elif later:
        outcome = "condition_retained"
    elif DIRECT_ONLY.search(new_text):
        # A matching restriction exists somewhere else in the target. Do not
        # infer that it is irrelevant from a ranking cutoff.
        outcome = "insufficient_evidence"
    elif handoff:
        outcome = "documented_condition_omission"
    else:
        outcome = "difference_without_documented_transfer"

    limited = [x["id"] for x in (earlier, later or anchor) if x]
    basis = list(dict.fromkeys([*ids.values(), *limited, *(["doc-migration"] if handoff else [])]))
    question = "Did the replacement keep the rule that Jira and Linear create a pull request directly?"
    ledger.append("scope-gap", "gap_opened", {
        "type": "documented_channel_scope", "question": question,
        "expected": "The original condition and a matching condition or named integration in the replacement.", "basis": basis,
    })
    ledger.append("scope-seed", "seed_proposed", {
        "gap_id": "scope-gap", "question": question, "source_id": "after",
    })
    ledger.append("stop", "run_stopped", {"reason": "Reviewed local document comparison completed"})
    state = ledger.read()
    return {
        "schema": "sil-explorer/agent-discovery-replay/v1",
        "mode": "test_fixture" if fixture else "pinned_document_replay",
        "engine_commit": PINNED_COMMIT,
        "agent": AGENT, "publisher": PUBLISHER, "condition": CONDITION, "question": question,
        "outcome": outcome, "limit": LIMIT,
        "handoff": {"documented": handoff, "url": MIGRATION_URL if handoff and not fixture else None},
        "evidence": [
            {"role": role, "url": source_url(role), "commit": SOURCES[role][0],
             "document_id": did, "text_sha256": captures[did]["text_sha256"],
             "passage_id": hit["id"] if hit else None,
             "passage_start_line": _line(captures[did]["text"], hit["start"]) if hit else None,
             "passage_end_line": _line(captures[did]["text"], hit["end"] - 1) if hit else None}
            for role, did, hit in (("before", ids["before"], earlier), ("after", ids["after"], later or anchor))
        ],
        "discovery": {"broad_hits": {key: len(scan["hits"]) for key, scan in broad.items()},
                      "focused_hits": {key: len(scan["hits"]) for key, scan in focused.items()},
                      "gap_id": "scope-gap", "seed_id": "scope-seed"},
        "journal_head": state["head"],
    }


def render_markdown(report):
    """Render the canonical result; do not reclassify in the presentation layer."""
    lines = ["# Agent Discovery evidence replay", "", f"- Mode: {report['mode']}",
             f"- Agent: {report['agent']}", f"- Condition: {report['condition']}",
             f"- Outcome: `{report['outcome']}`", f"- NGBSE: `{report['engine_commit']}`",
             f"- Journal head: `{report['journal_head']['digest']}`", "", report["limit"], "", "## Evidence", ""]
    for row in report["evidence"]:
        passage = row["passage_id"] or "not recorded"
        locator = (f"#L{row['passage_start_line']}-L{row['passage_end_line']}"
                   if row["passage_start_line"] is not None and report["mode"] != "test_fixture" else "")
        lines.append(f"- [{row['role']}]({row['url']}{locator}) · passage `{passage}`")
    link = report["handoff"]["url"]
    lines.append(f"- [Document replacement]({link})" if link else
                 f"- Document replacement: {'fixture' if report['handoff']['documented'] else 'not established'}")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", required=True, type=Path)
    parser.add_argument("--after", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path, help="New folder for the private replay outputs")
    args = parser.parse_args()
    args.output.mkdir()
    report = run_replay(args.before, args.after, args.output / "journal.sqlite")
    (args.output / "agent-discovery.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (args.output / "agent-discovery.md").write_text(render_markdown(report), encoding="utf-8")


if __name__ == "__main__":
    main()
