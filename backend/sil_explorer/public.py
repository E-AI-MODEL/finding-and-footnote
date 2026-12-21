"""The public finding: the only research output that leaves the backend.

Built deterministically from pipeline state and the journal. Texts are fixed
Dutch templates filled with recorded values; no model writes any of it. The
result is checked by validate.py before it is served.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from . import use_ngbse

use_ngbse()
import sil_sources as S  # noqa: E402
from ngbse import gaps as gap_engine  # noqa: E402

SCHEMA_ID = "sil-explorer/finding/v1"
MAX_DISPLAY = 1500
MAX_COMPARISONS = 40

PUBLISHER = {"github-api": "GitHub Advisory Database", "advisory-db-git": "GitHub Advisory Database (archief)",
             "osv-api": "OSV.dev", "nvd-api": "NVD", "cve-services": "CVE Program",
             "cvelist-git": "CVE Program (archief)", "kev-git": "CISA KEV (kopie op GitHub)",
             "kev-csv": "CISA KEV (kopie op GitHub, CSV-bestand)", "kev-feed": "CISA KEV (cisa.gov)", "epss-api": "FIRST EPSS",
             "github-issue": "GitHub-melding"}
FIELD = {"due_date": "Deadline om te herstellen", "cisa_action_due": "Deadline om te herstellen", "date_added": "Op de lijst gezet op",
         "cisa_exploit_add": "Op de lijst gezet op", "required_action": "Wat je moet doen", "cisa_required_action": "Wat je moet doen",
         "ransomware_use": "Gebruikt bij ransomware", "listed": "Staat op de lijst",
         "vulnerability_name": "Naam van het lek", "cisa_vulnerability_name": "Naam van het lek",
         "notes": "Notities", "short_description": "Korte beschrijving", "vendor_project": "Leverancier", "product": "Product",
         "forensic_triage": "Forensische triage", "severity": "Ernst", "cvss_v3_vector": "CVSS v3-vector",
         "cvss_v4_vector": "CVSS v4-vector", "cwes": "Soort fout (CWE)", "withdrawn_at": "Ingetrokken op",
         "cve_id": "CVE-nummer", "epss_percentage": "EPSS-score", "cna_affected": "Kwetsbare producten en versies",
         "affected": "Kwetsbare pakketten en versies", "affected_events": "Kwetsbare pakketten en versies",
         "affected_db_specific": "Aanvullende versie-informatie", "cpe_ranges": "Kwetsbare versies (CPE)",
         "cpe_criteria": "Kwetsbare producten (CPE)", "references": "Verwijzingen", "references_count": "Aantal verwijzingen",
         "state": "Status van de melding", "assigner": "Uitgegeven door", "summary": "Samenvatting",
         "details_sha": "Beschrijving (controlegetal)", "aliases": "Andere nummers",
         "cna_cvssv3_1_vector": "CVSS v3.1-vector", "cna_cvssv3_0_vector": "CVSS v3.0-vector",
         "cna_cvssv4_0_vector": "CVSS v4.0-vector", "nvd_cvss31_secondary_vector": "CVSS v3.1-vector",
         "vuln_status": "Status in NVD", "nvd_published_at": "Publicatie in NVD"}
FOCUS_FIELDS = {"deadline": {"due_date", "cisa_action_due", "date_added", "cisa_exploit_add"},
                "instruction": {"required_action", "cisa_required_action", "notes"},
                "versions": {"cna_affected", "affected", "affected_events", "cpe_ranges", "cpe_criteria", "affected_db_specific"},
                "severity": {"severity", "cvss_v3_vector", "cvss_v4_vector", "epss_percentage", "cwes", "cna_cvssv3_1_vector",
                             "cna_cvssv3_0_vector", "cna_cvssv4_0_vector", "nvd_cvss31_secondary_vector"},
                "status": {"withdrawn_at", "state", "listed", "ransomware_use", "vuln_status"}}
FIELD_SUBJECT = {name: subject for subject, names in FOCUS_FIELDS.items() for name in names}
MAX_QUESTIONS = 8
REPO = re.compile(r"\[relation\] ([A-Za-z0-9][A-Za-z0-9_.-]{0,60}/[A-Za-z0-9_.-]{1,80}) issue #\d+ ")
EDGE_LABEL = {"E1": "Dezelfde melding, op twee plekken bij GitHub",
              "E2": "OSV.dev neemt meldingen van GitHub over", "E3": "GitHub toont een EPSS-waarde van FIRST",
              "E4": "NVD neemt meldingen van het CVE Program over", "E5": "NVD toont KEV-gegevens van CISA",
              "E6": "Dezelfde lijst in twee bestandsvormen", "E7": "De kopie volgt de lijst op cisa.gov"}
TIMING = {"within_expected_refresh": "De overgenomen versie is van vóór de aanpassing. Dat is nog binnen de tijd die bijwerken meestal kost.",
          "persistence_candidate": "De overgenomen versie is van vóór de aanpassing, en langer niet bijgewerkt dan gebruikelijk.",
          "differs_after_refresh": "De overgenomen versie is nieuwer dan die van de bron en toont toch iets anders.",
          "timing_unknown": "Welke van de twee het eerst kwam, is niet te zien."}
FRESHNESS = {"current_priority": "Aangepast in de afgelopen 7 dagen", "current": "Aangepast in de afgelopen 30 dagen",
             "historical": "Aangepast langer dan 30 dagen geleden", "stale_republished": "Oudere aanpassing, pas opnieuw gepubliceerd",
             "modification_unverified": "Nieuwe versie; of de inhoud is aangepast, is niet te zien",
             "undated_review": "Geen datum bekend", "future_rejected": "De datum ligt in de toekomst"}
SIDE_BY_SIDE = (("cve-services", "cna_affected"), ("nvd-api", "cpe_ranges"), ("github-api", "affected"), ("osv-api", "affected_events"))
VERSION = re.compile(r"(?<![\w.])\d+(?:\.\d+){1,3}(?:[-.]?[A-Za-z0-9]+)?(?![\w.]*\.\d)")
HOST_PUBLISHER = {"api.github.com": "GitHub", "raw.githubusercontent.com": "GitHub (bestanden)", "api.osv.dev": "OSV.dev",
                  "services.nvd.nist.gov": "NVD", "cveawg.mitre.org": "CVE Program", "api.first.org": "FIRST EPSS",
                  "www.cisa.gov": "CISA"}


def clean(text, limit):
    text = "".join(ch if ch >= " " and ch != "\x7f" else " " for ch in str(text))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def low(label):
    """A label inside a sentence: lower-case start, but abbreviations such as CVSS stay as they are."""
    return label[:1].lower() + label[1:] if label[1:2].islower() else label


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def parse_fields(channel, ident, doc):
    """Re-derive a representation's fields from its captured document, with upstream's own extractors."""
    if channel in {"cve-services", "cvelist-git"}:
        return S.cve5_fields(doc)
    if channel == "nvd-api":
        row = next((r for r in doc.get("vulnerabilities") or [] if ((r or {}).get("cve") or {}).get("id") == ident), None)
        return S.nvd_fields(row["cve"]) if row else None
    if channel in {"osv-api", "advisory-db-git"}:
        return S.osv_fields(doc)
    if channel in {"kev-git", "kev-feed"}:
        row = next((v for v in doc.get("vulnerabilities") or [] if isinstance(v, dict) and v.get("cveID") == ident), None)
        return S.kev_fields(row) if row else None
    if channel == "github-api":
        if isinstance(doc, list):
            doc = next((a for a in doc if isinstance(a, dict) and a.get("ghsa_id") == ident), None)
        return S.ghsa_api_fields(doc) if doc else None
    return None


def expand(recorded, capture_sha, channel, ident, field, captures_dir):
    """A ledger value over 400 characters is stored as a digest. Recover the original from the capture
    and accept it only if it reproduces that digest."""
    if not isinstance(recorded, str) or not recorded.startswith("sha256:") or not capture_sha:
        return recorded
    blob = Path(captures_dir) / f"{capture_sha}.bin"
    try:
        data = blob.read_bytes()
        if sha256(data) != capture_sha:
            return recorded
        fields = parse_fields(channel, ident, json.loads(data))
        value = (fields or {}).get(field)
        text = value if isinstance(value, str) else S.canonical(value)
        if "sha256:" + sha256(text.strip().encode("utf-8")) == recorded:
            return text.strip()
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return recorded


def version_tokens(text):
    return sorted(set(VERSION.findall(text or "")))


def fragment(value, capture_sha, captures_dir):
    """A short excerpt of the captured bytes around the recorded value, when it occurs there literally."""
    if not capture_sha or not isinstance(value, str) or not 2 <= len(value) <= 200 or value in {"null", "true", "false", "empty"}:
        return None
    try:
        text = (Path(captures_dir) / f"{capture_sha}.bin").read_bytes().decode("utf-8", "replace")
    except OSError:
        return None
    at = text.find(value)
    if at < 0:
        return None
    return clean(text[max(0, at - 100): at + len(value) + 100], 420)


class Builder:
    def __init__(self, pipeline, *, final, run_id=None):
        self.p = pipeline
        self.final = final
        self.run_id = run_id or pipeline.dir.name
        self.state = pipeline.ledger.read()["state"]
        self.captures = pipeline.dir / "captures"
        self.focus_fields = set().union(*(FOCUS_FIELDS[f] for f in pipeline.scope["focus"])) if pipeline.scope["focus"] else set()
        self.evidence = {}
        self.by_oid = {}
        for (ident, channel), versions in pipeline.obs.items():
            for v in versions:
                for name, pair in (v.get("fields") or {}).items():
                    self.by_oid[pair[1]] = (ident, channel, v, name)
        self.retrieved = {m["sha256"]: m["retrieved_at"] for m in pipeline.fetcher.manifest if m.get("sha256")}

    # ---------------------------------------------------------------- panels and evidence
    def public_url(self, version, channel, ident):
        meta = version.get("meta") or {}
        if meta.get("html_url"):
            return meta["html_url"]
        if channel in {"advisory-db-git", "cvelist-git", "kev-git", "kev-csv"} and meta.get("commit") and meta.get("path"):
            repo = {"advisory-db-git": "github/advisory-database", "cvelist-git": "CVEProject/cvelistV5"}.get(channel, S.KEV_REPO)
            return f"https://github.com/{repo}/blob/{meta['commit']}/{meta['path']}"
        return {"nvd-api": f"https://nvd.nist.gov/vuln/detail/{ident}", "cve-services": f"https://www.cve.org/CVERecord?id={ident}",
                "osv-api": f"https://osv.dev/vulnerability/{ident}", "github-api": f"https://github.com/advisories/{ident}",
                "kev-feed": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                "epss-api": f"https://api.first.org/data/v1/epss?cve={ident}"}.get(channel, version.get("url"))

    def panel(self, role, oid):
        ident, channel, v, name = self.by_oid[oid]
        obs = self.state["observations"][oid]
        value = expand(obs["value"], v.get("capture"), channel, ident, name, self.captures)
        ref = "ev:" + oid[4:16]
        self.evidence[ref] = {
            "ref": ref, "observation": oid, "publisher": PUBLISHER.get(channel, channel), "record": ident, "field": name,
            "field_label": FIELD.get(name, name), "recorded_value": obs["value"], "version_at": obs["version_at"],
            "source_url": clean(v.get("url") or "", 600), "locator": clean(obs["locator"], 900), "sha256": v.get("capture"),
            "retrieved_at": self.retrieved.get(v.get("capture")), "commit": (v.get("meta") or {}).get("commit"),
            "fragment": fragment(obs["value"], v.get("capture"), self.captures)}
        return {"role": role, "publisher": PUBLISHER.get(channel, channel), "channel": channel, "record": ident,
                "value": clean(value, MAX_DISPLAY), "value_present": True, "published_at": v.get("published_at"),
                "effective_at": v.get("version_at"), "observed_at": self.retrieved.get(v.get("capture")),
                "url": clean(self.public_url(v, channel, ident) or "", 600), "evidence_ref": ref}

    def absent_panel(self, role, ident, channel, version):
        return {"role": role, "publisher": PUBLISHER.get(channel, channel), "channel": channel, "record": ident,
                "value": "afwezig", "value_present": False, "published_at": version.get("published_at"),
                "effective_at": version.get("version_at"), "observed_at": self.retrieved.get(version.get("capture")),
                "url": clean(self.public_url(version, channel, ident) or "", 600), "evidence_ref": None}

    def relevant(self, *fields):
        return bool(self.focus_fields & set(fields)) if self.focus_fields else True

    # ---------------------------------------------------------------- comparisons
    def revisions(self):
        out = []
        for key, rev in sorted(self.p.revisions.items()):
            ident, channel = rev["identifier"], rev.get("channel", "advisory-db-git")
            versions = sorted((v for v in self.p.obs.get((ident, channel), []) if v.get("version_at")), key=lambda v: v["version_at"])
            if len(versions) < 2:
                continue
            old, new = versions[-2], versions[-1]
            bracket = self.p.kev_brackets.get(ident, {}) if channel == "kev-git" else {}
            notes = ["Het tijdstip is het moment waarop de aanpassing is opgeslagen, niet het moment waarop de bron het besluit nam."]
            if bracket.get("note") == "changed" and not bracket.get("adjacent"):
                notes.append(f"De aanpassing gebeurde tussen {bracket['last_old_version_at']} en {bracket['first_new_version_at']}. "
                             "De versies daartussen zijn niet bekeken.")
            removed = channel == "kev-git" and new["fields"].get("listed", [None])[0] == "false"
            if removed:
                notes.append("Dit nummer staat niet meer in de nieuwere versie van de lijst. De andere gegevens zijn daarmee ook weg.")
            for name in (["listed"] if removed else sorted(rev["changed"], key=lambda f: (not self.relevant(f), f))):
                a = self.panel("earlier", old["fields"][name][1]) if name in old["fields"] else self.absent_panel("earlier", ident, channel, old)
                b = self.panel("later", new["fields"][name][1]) if name in new["fields"] else self.absent_panel("later", ident, channel, new)
                out.append({"id": "c:" + sha256(f"rev|{key}|{name}".encode())[:12], "kind": "revision", "result": "changed",
                            "field": name, "field_label": FIELD.get(name, name), "record": ident,
                            "relevant": removed or self.relevant(name),
                            "relation": {"type": "same_record", "directed": True, "label": "Nieuwere versie van dezelfde melding",
                                         "documentation": None, "edge": None},
                            "panels": [a, b], "timing": None, "freshness": FRESHNESS.get(rev["freshness"]["status"]),
                            "notes": notes, "analysis": None})
        return out

    def lineage(self):
        edges = {e["id"]: e for e in self.p.cfg["lineage_edges"]}
        out = []
        rows = [("different", d, d["field"], d["downstream_field"]) for _, d in sorted(self.p.differences.items())]
        for c in self.p.controls:
            edge = edges[c["edge"]]
            fd = next((p[1] for p in edge["fields"] if not isinstance(p, str) and p[0] == c["field"]), c["field"])
            rows.append(("equal", c, c["field"], fd))
        for result, row, fu, fd in rows:
            refs = row["observations"]
            if any(r not in self.by_oid or r not in self.state["observations"] for r in refs):
                continue
            edge = edges[row["edge"]]
            a, b = self.panel("source", refs[0]), self.panel("later", refs[1])
            out.append({"id": "c:" + sha256(("lin|" + row.get("key", row["edge"] + a["record"] + fu + str(a["effective_at"]) + str(b["effective_at"]))).encode())[:12],
                        "kind": "lineage", "result": result, "field": fu, "field_label": FIELD.get(fu, fu), "record": a["record"],
                        "relevant": self.relevant(fu, fd),
                        "relation": {"type": "documented_lineage", "directed": True, "label": EDGE_LABEL.get(edge["id"], "De ene bron neemt het over van de andere"),
                                     "documentation": edge["documentation"], "edge": edge["id"]},
                        "panels": [a, b], "timing": TIMING.get(row.get("timing")) if result == "different" else None,
                        "freshness": None, "notes": [], "analysis": None})
        return out

    def mentions(self):
        out = []
        for key, rev in sorted(self.p.revisions.items()):
            if rev.get("channel") != "kev-git" or "due_date" not in rev["changed"]:
                continue
            versions = sorted((v for v in self.p.obs.get((rev["identifier"], "kev-git"), []) if v.get("version_at")), key=lambda v: v["version_at"])
            if not versions or "due_date" not in versions[-1]["fields"]:
                continue
            for m in self.p._downstream_mentions(rev):
                report = self.p.reports.get(m["url"]) or {}
                oid = next((o for o in report.get("observations") or [] if o in self.state["observations"]), None)
                if not m.get("value_checked") or not oid:
                    continue
                shown = ("earlier_value_shown" if m["shows_old"] and not m["shows_new"] else "new_value_shown" if m["shows_new"] and not m["shows_old"]
                         else "both_values_shown" if m["shows_old"] else "value_not_found")
                obs = self.state["observations"][oid]
                ref = "ev:" + oid[4:16]
                self.evidence[ref] = {"ref": ref, "observation": oid, "publisher": f"{m['repo']} (GitHub-melding #{m['number']})",
                                      "record": obs["record"], "field": "issue_text", "field_label": "Tekst van de GitHub-melding",
                                      "recorded_value": obs["value"], "version_at": obs["version_at"], "source_url": clean(m["url"], 600),
                                      "locator": clean(obs["locator"], 900), "sha256": m.get("capture"),
                                      "retrieved_at": self.retrieved.get(m.get("capture")), "commit": None,
                                      "fragment": fragment(m["old_value"] if m["shows_old"] else m["new_value"], m.get("capture"), self.captures)}
                text = {"earlier_value_shown": f"toont de oude datum {m['old_value']}", "new_value_shown": f"toont de nieuwe datum {m['new_value']}",
                        "both_values_shown": f"toont zowel {m['old_value']} als {m['new_value']}",
                        "value_not_found": "geen van beide datums staat in de tekst"}[shown]
                issue = {"role": "b", "publisher": f"{m['repo']} (GitHub-melding #{m['number']})", "channel": "github-issue",
                         "record": rev["identifier"], "value": text, "value_present": shown != "value_not_found",
                         "published_at": m.get("created_at"), "effective_at": m.get("updated_at"),
                         "observed_at": self.retrieved.get(m.get("capture")), "url": clean(m["url"], 600), "evidence_ref": ref}
                a = self.panel("a", versions[-1]["fields"]["due_date"][1])
                notes = ["Dat een GitHub-melding dit nummer noemt, bewijst niet dat deze partij gegevens van deze bron haalt."]
                if m.get("persistence_candidate"):
                    notes.append("De melding is geopend vóór de aanpassing, staat nog open en toont alleen de oude datum.")
                if m.get("stale_after_revision"):
                    notes.append("De melding is geopend na de aanpassing en toont toch alleen de oude datum.")
                out.append({"id": "c:" + sha256(f"men|{key}|{m['url']}".encode())[:12], "kind": "mention", "result": shown,
                            "field": "due_date", "field_label": FIELD["due_date"], "record": rev["identifier"],
                            "relevant": self.relevant("due_date"),
                            "relation": {"type": "compared", "directed": False, "label": "Vergeleken", "documentation": None, "edge": None},
                            "panels": [a, issue], "timing": None, "freshness": None, "notes": notes,
                            "analysis": {"old_value": m["old_value"], "new_value": m["new_value"], "issue_state": m.get("state"),
                                         "created_before_revision": bool(m.get("created_before_revision"))}})
        return out

    def side_by_side(self):
        out = []
        subjects = {}
        for ident in self.p.scope["identifiers"] or sorted(self.p.ids)[:6]:
            root = ident if S.CVE.fullmatch(ident) else self.p.alias.get(ident, ident)
            subjects.setdefault(root, set()).update({ident, self.p.alias.get(ident)} - {None})
            subjects[root].add(root)
        for root, idents in sorted(subjects.items()):
            panels = []
            for channel, name in SIDE_BY_SIDE:
                for ident in sorted(idents):
                    v = self.p.latest(ident, channel)
                    if v and name in v["fields"] and version_tokens(expand(v["fields"][name][0], v.get("capture"), channel, ident, name, self.captures)):
                        panels.append((self.panel("abcdefgh"[len(panels)], v["fields"][name][1]), name))
            if len(panels) < 2:
                continue
            tokens = [version_tokens(p["value"]) for p, _ in panels]
            shared = sorted(set(tokens[0]).intersection(*tokens[1:]))
            complete = all(not p["value"].endswith("…") and not p["value"].startswith("sha256:") for p, _ in panels)
            out.append({"id": "c:" + sha256(f"sbs|{root}".encode())[:12], "kind": "side_by_side", "result": "not_directly_comparable",
                        "field": "affected_versions", "field_label": "Kwetsbare versies", "record": root,
                        "relevant": self.relevant(*[n for _, n in panels]),
                        "relation": {"type": "compared", "directed": False, "label": "Vergeleken", "documentation": None, "edge": None},
                        "panels": [p for p, _ in panels], "timing": None, "freshness": None,
                        "notes": ["De bronnen schrijven dit elk op hun eigen manier op. De waarden staan naast elkaar, maar zijn niet als gelijk beoordeeld.",
                                  "We zeggen hiermee niet welke beschrijving technisch klopt."],
                        "analysis": {"shared_versions": shared[:40], "complete": complete,
                                     "only_in": [{"role": p["role"], "versions": sorted(set(t) - set(shared))[:40]} for (p, _), t in zip(panels, tokens)]}})
        return out

    # ---------------------------------------------------------------- whole finding
    def build(self):
        p = self.p
        comps = self.revisions() + self.mentions() + self.lineage() + self.side_by_side()
        comps.sort(key=lambda c: (not c["relevant"], {"revision": 0, "mention": 1, "lineage": 2, "side_by_side": 3}[c["kind"]],
                                  c["result"] == "equal", c["id"]))
        dropped = max(0, len(comps) - MAX_COMPARISONS)
        comps = comps[:MAX_COMPARISONS]
        used = {pn["evidence_ref"] for c in comps for pn in c["panels"] if pn["evidence_ref"]}
        evidence = [self.evidence[r] for r in sorted(used)]
        records, links = {}, {}
        for c in comps:
            ids = []
            for pn in c["panels"]:
                rid = "r:" + sha256(f"{pn['channel']}|{pn['record']}|{pn['publisher']}".encode())[:10]
                records.setdefault(rid, {"id": rid, "publisher": pn["publisher"], "record": pn["record"], "url": pn["url"]})
                ids.append(rid)
            for a, b in zip(ids, ids[1:]):
                if a == b:
                    continue
                k = (a, b) if c["relation"]["directed"] else tuple(sorted((a, b)))
                links.setdefault(k + (c["relation"]["directed"],), {"from": k[0], "to": k[1], "directed": c["relation"]["directed"],
                                                                    "label": c["relation"]["label"] if c["relation"]["directed"] else "Records vergeleken"})
        hosts = {}
        for m in p.fetcher.manifest:
            if not m.get("cached"):
                h = hosts.setdefault(m["host"], {"ok": 0, "failed": {}, "search_failed": 0})
                if m["status"] == "observed":
                    h["ok"] += 1
                elif m["path"].startswith("/search/"):
                    h["search_failed"] += 1
                else:
                    h["failed"][m["status"]] = h["failed"].get(m["status"], 0) + 1
        sources = [{"publisher": HOST_PUBLISHER.get(h, h), "host": h, "retrieved": v["ok"],
                    "problems": [{"status": k, "count": n} for k, n in sorted(v["failed"].items()) if k != "no_result"]}
                   for h, v in sorted(hosts.items())]
        outcome, status = self.outcome(comps, hosts)
        return {"schema": SCHEMA_ID, "run_id": self.run_id, "final": self.final, "origin": "live_research",
                "outcome": outcome, "evidence_status": status, "observed_at": p.window.reference.isoformat(),
                "scope": {"mode": p.scope["mode"], "identifiers": p.scope["identifiers"], "focus": p.scope["focus_labels"],
                          "keywords": p.scope["keywords"], "examined_records": sorted(p.ids)[:20] if comps else [],
                          "window_days": p.window.days},
                "answer": self.answer(comps, outcome), "comparisons": comps,
                "records": list(records.values()), "links": list(links.values()), "sources": sources,
                "not_established": self.not_established(comps, hosts, dropped), "open_questions": self.open_questions(),
                "evidence": evidence,
                "counts": {"requests": p.fetcher.requests, "observations": len(self.state["observations"]),
                           "comparisons": len(comps), "different": sum(c["result"] in {"different", "changed", "earlier_value_shown"} for c in comps),
                           "equal": sum(c["result"] == "equal" for c in comps), "rounds": p.round}}

    def outcome(self, comps, hosts):
        p = self.p
        ok = sum(v["ok"] for v in hosts.values())
        failed = {}
        for v in hosts.values():
            for k, n in v["failed"].items():
                failed[k] = failed.get(k, 0) + n
        hard = {k: n for k, n in failed.items() if k in {"rate_limited", "unreachable", "blocked", "error", "budget_exhausted"}}
        diff = any(c["result"] in {"different", "earlier_value_shown", "both_values_shown"} for c in comps)
        changed = any(c["result"] == "changed" for c in comps)
        equal = any(c["result"] == "equal" for c in comps)
        status = ("difference_observed" if diff else "change_observed" if changed else "equal_in_examined_records" if equal
                  else "not_directly_comparable" if comps else "none")
        if p.was_cancelled or p.stop_reason == "cancelled":
            return "cancelled", status
        if not self.final:
            return "in_progress", status
        if p.stop_reason == "runtime_budget":
            return "timeout", status
        if not comps:
            if ok == 0 and hard:
                return ("rate_limited" if hard.get("rate_limited", 0) >= max(hard.values()) else "source_unavailable"), status
            if ok == 0 and any(v["search_failed"] for v in hosts.values()):
                return "source_unavailable", status
            return ("insufficient_evidence" if self.state["observations"] else "no_sources"), status
        if hard or p.stop_reason in {"request_budget", "action_budget"}:
            return "partial", status
        return ("completed" if diff or changed else "no_difference" if equal else "insufficient_evidence"), status

    def answer(self, comps, outcome):
        def short(v):
            return clean(v, 70)

        rel = [c for c in comps if c["relevant"]] or comps
        focus = ", ".join(self.p.scope["focus_labels"])
        parts = []
        if self.focus_fields and not any(c["relevant"] for c in comps) and comps:
            parts.append(f"Over {focus} vonden we niets dat te vergelijken is.")
        revs = [c for c in rel if c["kind"] == "revision"]
        for c in revs[:2]:
            a, b = c["panels"]
            if c["field"] == "listed":
                parts.append(f"{c['record']} staat {'niet meer' if b['value'] == 'false' else 'nu'} in {a['publisher']}"
                             f". Dat veranderde tussen {a['effective_at'][:10]} en {b['effective_at'][:10]}.")
            elif len(a["value"]) <= 70 and len(b["value"]) <= 70:
                parts.append(f"{a['publisher']} heeft “{low(c['field_label'])}” van {c['record']} aangepast van “{short(a['value'])}” naar “{short(b['value'])}”.")
            else:
                parts.append(f"{a['publisher']} heeft “{low(c['field_label'])}” van {c['record']} aangepast.")
        if len(revs) > 2:
            parts.append(f"Er zijn nog {len(revs) - 2} andere gegevens aangepast.")
        men = [c for c in rel if c["kind"] == "mention"]
        stale = sum(c["result"] == "earlier_value_shown" for c in men)
        if stale:
            parts.append(f"In {stale} van de {len(men)} bekeken GitHub-meldingen staat nog de oude datum.")
        elif men:
            parts.append(f"In de {len(men)} bekeken GitHub-meldingen staat niet alleen de oude datum.")
        lin = [c for c in rel if c["kind"] == "lineage"]
        diffs = [c for c in lin if c["result"] == "different"]
        for c in diffs[:2]:
            a, b = c["panels"]
            parts.append(f"“{c['field_label']}” van {c['record']} is niet hetzelfde bij {a['publisher']} en {b['publisher']}.")
        if len(diffs) > 2:
            parts.append(f"Er zijn nog {len(diffs) - 2} andere verschillen gevonden.")
        eq = [c for c in lin if c["result"] == "equal"]
        if eq and self.focus_fields and not diffs:
            groups = {}
            for c in eq:
                g = groups.setdefault((c["field_label"], c["record"], c["panels"][0]["value"]), [])
                for pn in c["panels"]:
                    if pn["publisher"] not in g:
                        g.append(pn["publisher"])
            for (label, record, value), pubs in list(groups.items())[:2]:
                parts.append(f"“{label}” van {record} is hetzelfde bij {', '.join(pubs[:-1])} en {pubs[-1]}: “{short(value)}”.")
            if len(groups) > 2:
                parts.append(f"Ook {len(groups) - 2} andere gegevens zijn hetzelfde.")
        elif eq:
            parts.append(f"{len(eq)} vergeleken gegevens zijn hetzelfde bij de bekeken bronnen.")
        for c in [c for c in rel if c["kind"] == "side_by_side"][:1]:
            shared = c["analysis"]["shared_versions"]
            pubs = [pn["publisher"] for pn in c["panels"]]
            parts.append(f"{', '.join(pubs[:-1])} en {pubs[-1]} schrijven de kwetsbare versies van {c['record']} elk op hun eigen manier op. "
                         "We hebben ze naast elkaar gezet, maar niet als gelijk beoordeeld. "
                         + (f"Deze versies noemen ze allemaal: {', '.join(shared[:6])}." if shared
                            else "Er is geen versie die ze allemaal noemen."))
        other = [c for c in comps if not c["relevant"] and c["result"] in {"changed", "different"}]
        if self.focus_fields and other and any(c["relevant"] for c in comps):
            c = other[0]
            where = f"“{low(c['field_label'])}” bij {c['panels'][-1]['publisher']}"
            parts.append(f"Buiten je vraag viel nog iets op: {where}." if len(other) == 1
                         else f"Buiten je vraag vielen nog {len(other)} dingen op, bijvoorbeeld {where}.")
        if not parts:
            parts.append({"no_sources": "We vonden geen bronnen bij deze vraag.",
                          "insufficient_evidence": "We vonden wel bronnen, maar niets dat te vergelijken is.",
                          "rate_limited": "Het is niet gelukt: de bronnen laten even geen nieuwe aanvragen toe.",
                          "source_unavailable": "Het is niet gelukt: de bronnen waren niet bereikbaar.",
                          "timeout": "De tijd was op voordat we iets konden vergelijken.",
                          "cancelled": "Gestopt voordat we iets konden vergelijken.",
                          "in_progress": "Nog niets om te tonen."}.get(outcome, "We konden niets vergelijken."))
        return clean(" ".join(parts), 1200)

    def open_questions(self):
        """The engine's own open questions (its gap detector on the journal), in fixed Dutch sentences.
        A question is not a finding: it says what the sources did not answer. Questions about one
        record are taken together, so the reader gets one line per record and kind."""
        if not self.final:
            return []
        snap = self.p.ledger.read()
        s, groups = snap["state"], {}

        def note(kind, record, item, subject=None):
            if S.CVE.fullmatch(record) or S.GHSA.fullmatch(record):
                group = groups.setdefault((kind, record), {"items": [], "subjects": set()})
                if item not in group["items"]:
                    group["items"].append(item)
                group["subjects"].add(subject)

        for gap in gap_engine.detect(snap):
            obs = [s["observations"][r] for r in gap.basis if r in s["observations"]]
            if gap.type == "claim_evidence":
                statement = next((s["claims"][r]["statement"] for r in gap.basis if r in s["claims"]), "")
                record = next((o["record"] for o in obs), None) or next(iter(S.identifiers(statement)), None)
                repo = REPO.match(statement)
                if record and repo:
                    note("relation", record, repo.group(1))
                elif record and statement.startswith("[difference]"):
                    note("difference", record, None)
                elif record and statement.startswith("[consequence]"):
                    note("consequence", record, None)
                continue
            if gap.type.startswith("expected_"):
                exp = next((s["expectations"][r] for r in gap.basis if r in s["expectations"]), None)
                record, name = (exp["record"], exp["field"]) if exp else (None, None)
            else:
                record, name = (obs[0]["record"], obs[0]["field"]) if obs else (None, None)
                if obs and s["sources"].get(obs[0]["source_id"], {}).get("origin") == "first-epss":
                    continue                      # EPSS is recomputed daily; a change there is expected
            if record and name in FIELD and gap.type in {"temporal_change", "version_conflict", "expected_temporal"}:
                note(gap.type, record, f"“{low(FIELD[name])}”", FIELD_SUBJECT.get(name))
            elif record and name in FIELD and gap.type.startswith("expected_"):
                note("expected", record, f"“{low(FIELD[name])}”", FIELD_SUBJECT.get(name))

        def listed(items, rest):
            shown = items[:3]
            more = len(items) - len(shown)
            if more:
                return ", ".join(shown) + f" en nog {more} {rest}"
            return shown[0] if len(shown) == 1 else ", ".join(shown[:-1]) + " en " + shown[-1]

        out = []
        for (kind, record), group in groups.items():
            items, many = group["items"], len(group["items"]) > 1
            subject = next(iter(group["subjects"])) if len(group["subjects"]) == 1 else None
            text = {
                "relation": lambda: f"{'Halen' if many else 'Haalt'} {listed(items, 'andere')} {'hun' if many else 'zijn'} gegevens over {record} bij deze bron? Dat is niet aangetoond.",
                "difference": lambda: f"Waarom verschillen de bronnen over {record}? Daar is geen uitleg bij gevonden.",
                "consequence": lambda: f"Had het verschil bij {record} gevolgen? Dat is niet aangetoond.",
                "temporal_change": lambda: f"Waarom {'zijn' if many else 'is'} {listed(items, 'andere gegevens')} van {record} aangepast? De bron geeft geen reden.",
                "version_conflict": lambda: f"Voor {listed(items, 'andere gegevens')} van {record} staan twee waarden met hetzelfde tijdstip. Welke geldt, is niet bekend.",
                "expected_temporal": lambda: f"Van {listed(items, 'andere gegevens')} van {record} is maar één versie gevonden. Of het eerder anders was, is niet bekend.",
                "expected": lambda: f"{listed(items, 'andere gegevens')} van {record} {'zijn' if many else 'is'} niet gevonden.",
            }[kind]()
            out.append({"text": clean(text[0].upper() + text[1:], 300), "record": record, "subject": subject})
        return out[:MAX_QUESTIONS]

    def not_established(self, comps, hosts, dropped):
        p, out = self.p, []
        out.append("Welke bron een beveiligingsteam heeft gebruikt, en wat zo'n team heeft gezien of gedaan.")
        out.append("Of wat een bron meldt ook technisch klopt. Je ziet alleen wat er staat.")
        kinds = {c["kind"] for c in comps}
        results = {c["result"] for c in comps}
        if "different" in results:
            out.append("Waarom de bronnen verschillen. Het kan zijn dat een bron nog niet is bijgewerkt, een eigen oordeel geeft, of het alleen anders opschrijft.")
        if "revision" in kinds:
            out.append("Waarom de bron de melding heeft aangepast.")
        if "mention" in kinds:
            out.append("Of de partijen achter de bekeken GitHub-meldingen hun gegevens van deze bron halen.")
        if "equal" in results:
            out.append("Gelijk betekent: gelijk in wat is bekeken. Bronnen die van elkaar overnemen, tellen niet als onafhankelijke bevestiging.")
        if not comps:
            out.append("Dat er niets te vergelijken was, betekent niet dat er niets aan de hand is.")
        for h, v in sorted(hosts.items()):
            if v["search_failed"]:
                out.append(f"{v['search_failed']} keer verder zoeken bij {HOST_PUBLISHER.get(h, h)} is niet gelukt. Vermeldingen op andere plekken kunnen daardoor zijn gemist.")
            bad = {k: n for k, n in v["failed"].items() if k != "no_result"}
            if bad:
                why = "limiet bereikt" if "rate_limited" in bad else "niet bereikbaar"
                out.append(f"Niet alles nagekeken bij {HOST_PUBLISHER.get(h, h)}: {why} ({sum(bad.values())} keer).")
        for cve, b in sorted(p.kev_brackets.items()):
            if b.get("note") == "not_listed":
                out.append(f"{cve} staat niet in de bekeken versie van de CISA KEV-lijst.")
            elif b.get("note") == "no_earlier_mirror_version":
                out.append(f"Van {cve} in de CISA KEV-lijst was geen oudere versie op te halen. Of er eerder iets is aangepast, is daarom niet bekend.")
            elif b.get("note") == "unchanged_since_first_version":
                out.append(f"{cve} in de CISA KEV-lijst is vergeleken met de versie van {b['first_version_at'][:10]}. De versies daartussen zijn niet apart bekeken.")
        if p.stop_reason in {"runtime_budget", "request_budget", "action_budget", "round_budget"} or dropped:
            out.append("Er is gestopt bij de grens voor tijd of aantal aanvragen. Verder is er niet gezocht.")
        if dropped:
            out.append(("Eén vergelijking is" if dropped == 1 else f"{dropped} vergelijkingen zijn")
                       + " niet getoond: het resultaat zou anders te groot worden.")
        out.extend(p.scope.get("not_examined") or [])
        return [clean(x, 400) for x in out][:16]


def build(pipeline, *, final, run_id=None):
    return Builder(pipeline, final=final, run_id=run_id).build()
