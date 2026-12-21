"""Dossier 4.1 as a separate, read-only reference collection.

Served only through /v1/history and always marked as historical documented
research. It is never read by the research pipeline. The files are checked
against their release manifest on every load; a mismatch disables the section.
"""
from __future__ import annotations

import hashlib
import json

from . import PINNED_COMMIT, use_ngbse
from .public import clean

MANIFEST = "Security-Information-Loss-v4.1-manifest.json"
REPO = "https://github.com/E-AI-MODEL/NGBSE20.3"
KIND_NL = {"case_study": "Casus", "comparative_study": "Vergelijkend onderzoek", "cross_consumer_trace": "Vergelijking van ontvangersroutes"}
LOSS_NL = {"temporal_loss": "Verschil in tijd", "semantic_loss": "Verschil in betekenis", "instruction_loss": "Verschil in instructie",
           "delivery_gap": "Verschil in aflevering", "representation_divergence": "Uiteenlopende weergave",
           "comparison": "Vergelijking zonder classificatie als informatieverlies"}


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load():
    _, sil = use_ngbse()
    manifest = json.loads((sil / MANIFEST).read_text())
    checks = {name: _sha(sil / name) == entry["sha256"] for name, entry in manifest["files"].items()}
    checks.update({name: _sha(sil / name) == digest for name, digest in manifest["inputs"].items()})
    if not all(checks.values()):
        return {"available": False, "reason": "manifest_mismatch", "findings": []}
    d = json.loads((sil / manifest["pdf_embedded_file"]).read_text())
    register = json.loads((sil / d["evidence_register"]["file"]).read_text())["canonical_sources"]
    added = d["added_sources"]["sources"]
    statuses, losses = d["evidence_statuses"], {x["id"]: x for x in d["loss_types"]}
    base = f"{REPO}/blob/{PINNED_COMMIT}/experiments/sil-reproduction/"
    findings = []
    for f in d["findings"]:
        sources = []
        for sid in f["source_ids"]:
            e = register.get(sid) or added.get(sid) or {}
            urls = [u for u in e.get("source_urls") or [] if isinstance(u, str) and u.startswith("https://")]
            sources.append({"id": sid, "title": clean(e.get("title") or sid, 300), "url": clean(urls[0], 600) if urls else None,
                            "links": len(urls), "recheck": e.get("recheck_status") if e.get("kind") == "ci_recheck" else None})
        hypothesis = f["evidence_status"].startswith("hypothesis")
        no_loss_class = f["loss_type"] == "comparison"
        findings.append({
            "id": f["id"], "kind": f["kind"], "kind_label": KIND_NL.get(f["kind"], f["kind"]), "title": clean(f["title"], 200),
            "loss_type": f["loss_type"], "loss_type_label": LOSS_NL.get(f["loss_type"], (losses.get(f["loss_type"]) or {}).get("label", f["loss_type"])),
            "evidence_status": f["evidence_status"], "evidence_status_label": clean(statuses.get(f["evidence_status"], f["evidence_status"]), 120),
            "category": "historical_hypothesis" if hypothesis else "comparison_without_loss_classification" if no_loss_class else "historical_documented",
            "parties": [{"name": clean(p["name"], 120), "role": clean(p["role"], 120)} for p in f["parties"]],
            "handoff": clean(f["handoff"], 300), "finding": clean(f["finding"], 900), "limit": clean(f["limit"], 900),
            "sources": sources, "pdf_page": f["pdf_page"]})
    return {"available": True, "origin": "historical_documented_research", "dossier_version": d["dossier_version"],
            "edition_date": d["edition_date"], "evidence_cutoff": d["evidence_cutoff_utc"], "language": d["language"],
            "title": d["title"], "classification_note": clean(d["classification_note"], 900),
            "manifest_verified": True, "files_checked": len(checks), "pinned_commit": PINNED_COMMIT,
            "pdf_url": base + "Security_Information_Loss_v4.1_EN.pdf", "json_url": base + manifest["pdf_embedded_file"],
            "manifest_url": base + MANIFEST, "findings": findings}
