"""The public finding: the only research output that leaves the backend.

Built deterministically from pipeline state and the journal. Texts are fixed
English templates filled with recorded values; no model writes any of it. The
result is checked by validate.py before it is served.
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path

from . import use_ngbse
from . import agent_docs as D
from . import external_sources as X
from . import nuggets
from . import receivers
from . import story
from .reading import once_per_file
from .chain import SAME_LIMITS, same_limits
from .conclude import CHANNEL_GROUP, GROUP_LABEL, clean, derive, low, sha256, stated_severity  # noqa: F401  (re-exported)

use_ngbse()
import sil_sources as S  # noqa: E402
from ngbse import gaps as gap_engine  # noqa: E402

SCHEMA_ID = "sil-explorer/finding/v3"
MAX_DISPLAY = 4000
from .audit import MAX_CANDIDATES, cvss_base

MAX_COMPARISONS = MAX_CANDIDATES  # validator input bound, not a display cap

PUBLISHER = {"github-api": "GitHub Advisory (API)", "advisory-db-git": "GitHub Advisory (Archive)",
             "osv-api": "OSV.dev", "nvd-api": "NVD", "cve-services": "CVE Program",
             "cvelist-git": "CVE Program (Archive)", "kev-git": "CISA KEV (GitHub mirror)",
             "kev-csv": "CISA KEV (GitHub mirror, CSV)", receivers.SCANNER: receivers.SCANNER_NAME, "kev-feed": "CISA KEV (cisa.gov)", "epss-api": "FIRST EPSS",
             "github-issue": "GitHub issue", **X.PUBLISHERS, **D.PUBLISHERS}
FIELD = {**D.LABEL, "due_date": "Remediation due date", "cisa_action_due": "Remediation due date", "date_added": "Added to CISA KEV",
         "cisa_exploit_add": "Added to CISA KEV", "required_action": "Required action", "cisa_required_action": "Required action",
         "ransomware_use": "Known ransomware use", "listed": "On CISA KEV catalog",
         "vulnerability_name": "Vulnerability name", "cisa_vulnerability_name": "Vulnerability name",
         "notes": "Notes", "short_description": "Short description", "vendor_project": "Vendor", "product": "Product",
         "forensic_triage": "Forensic triage", "severity": "Severity", "cvss_v3_vector": "CVSS v3 vector",
         "cvss_v4_vector": "CVSS v4 vector", "cwes": "Weakness (CWE)", "withdrawn_at": "Withdrawn at",
         "cve_id": "CVE ID", "epss_percentage": "EPSS score", "cna_affected": "Affected products and versions",
         "cna_default_status": "Status without a version", "adp_ssvc": "CISA assessment (SSVC)",
         "affected": "Affected packages and versions", "affected_events": "Affected packages and versions",
         "affected_db_specific": "Additional version details", "cpe_ranges": "Affected versions (CPE)", "scanner_ranges": "Affected versions (scanner data)", "scanner_reason": "Why the scanner data exists",
         "cpe_criteria": "Affected products (CPE)", "references": "References", "references_count": "Reference count",
         "state": "Record state", "assigner": "Assigned by", "summary": "Summary",
         "details_sha": "Description", "aliases": "Aliases",
         "cna_cvssv3_1_vector": "CVSS v3.1 vector", "cna_cvssv3_0_vector": "CVSS v3.0 vector",
         "cna_cvssv4_0_vector": "CVSS v4.0 vector", "nvd_cvss31_secondary_vector": "CVSS v3.1 vector",
         "nvd_cvss31_primary_vector": "CVSS v3.1 vector (NVD assessment)", "description": "Description",
         "vuln_status": "NVD status", "nvd_published_at": "Published in NVD",
         "vendor_affected": "Vendor affected products", "vendor_status": "Vendor product status",
         "severity_score": "Severity score", "scores": "Publisher scores", "publication_dates": "Publication dates",
         "customer_action_required": "Customer action required", "vendor_articles": "Vendor advisory article references",
         "matching_record_count": "Matching records", "disclosure_dates": "Disclosure dates (not exploit publication dates)"}
# Values the engine derives instead of copying: an excerpt of the source text around them would show unrelated text.
COMPUTED = {"references_count", "listed", "details_sha", "references", "aliases", "cwes"}
# Edges the engine walks from the copy it can read history of. For the reader the publisher's own site comes first.
REVERSED = {"E7"}
FOCUS_FIELDS = {"deadline": {"due_date", "cisa_action_due"},
                "instruction": {"required_action", "cisa_required_action", "notes"},
                "versions": {"cna_affected", "affected", "affected_events", "cpe_ranges", "cpe_criteria", "affected_db_specific"},
                "severity": {"severity", "cvss_v3_vector", "cvss_v4_vector", "epss_percentage", "cwes", "cna_cvssv3_1_vector",
                             "cna_cvssv3_0_vector", "cna_cvssv4_0_vector", "nvd_cvss31_secondary_vector", "nvd_cvss31_primary_vector"},
                "status": {"withdrawn_at", "state", "listed", "ransomware_use", "vuln_status", "date_added", "cisa_exploit_add"},
                "exploited": set()}          # about which records, so no field of them is left out
FIELD_SUBJECT = {name: subject for subject, names in FOCUS_FIELDS.items() for name in names}
# The channels whose older versions are read, and the part of the address that tells them apart in the journal.
REVISION_CHANNELS = {"advisory-db-git": "/github/advisory-database/", "kev-git": "/cisagov/kev-data/", "cvelist-git": "/CVEProject/cvelistV5/"}
# A first value here is the ordinary next step of a new record; only another value is a change. The engine keeps the same rule.
FIRST_IS_NO_CHANGE = {"adp_ssvc"}
NON_SUBSTANTIVE = {"published_at", "github_reviewed_at", "adp_containers", "cna_updated_at"}
MAX_QUESTIONS, MAX_RECORDS = 256, 2048
REPO = re.compile(r"\[relation\] ([A-Za-z0-9][A-Za-z0-9_.-]{0,60}/[A-Za-z0-9_.-]{1,80}) issue #\d+ ")
EDGE_LABEL = {"E1": "Same advisory, published through the GitHub API and the GitHub archive",
              "E2": "OSV.dev imports advisories from GitHub", "E3": "GitHub shows an EPSS value from FIRST",
              "E4": "NVD imports records from the CVE Program", "E5": "NVD shows KEV data from CISA",
              "E6": "Same catalog in two file formats", "E7": "The GitHub mirror follows the catalog on cisa.gov"}
TIMING = {"within_expected_refresh": "The downstream copy predates the change. That is still within the usual refresh time.",
          "persistence_candidate": "The downstream copy predates the change and has gone longer without an update than usual.",
          "differs_after_refresh": "The downstream copy has a later version date than the source and still shows a different value.",
          "timing_unknown": "Which of the two came first cannot be told."}
BAD_WHY = (("rate_limited", "rate limited"), ("unreachable", "unreachable"), ("blocked", "request refused"),
           ("budget_exhausted", "request limit reached"), ("undated", "record without a usable date"),
           ("parse_error", "unexpected response format"))
LOOKUP_GROUP = {"cve": "cve", "cve-history": "cve", "nvd": "nvd", "nvd-history": "nvd", "osv": "osv", "epss": "epss",
                "epss-date": "epss", "advisory": "github", "history": "github", "ghsa-for-cve": "github"}
SEARCH_GROUP = {"github-issues": "issues", "github-advisory-repo": "github", "nvd-keyword": "nvd"}


def trace_group(entry):
    """The publication a step of the run was about, or None."""
    task = entry.get("task")
    if task == D.GROUP:
        return D.GROUP
    if task == "lookup":
        return LOOKUP_GROUP.get(entry.get("route"))
    if task == "kev":
        return "cisa"
    if task == "publications":
        return "cve"
    if task == "search":
        return SEARCH_GROUP.get(entry.get("provider"))
    return "issues" if task == "read_issue" else None
OTHER_FIELD = {"nvd_change": "Entry in NVD's change log", "issue_state": "State of a public issue", "issue_created_at": "Opening of a public issue", "issue_labels": "Labels of a public issue",
               "issue_author": "Author of a public issue", "issue_state_kept": "State kept in an issue", "comment_author": "Author of an answer", "comment_ref": "Reference in an answer",
               "comment_state": "State kept in an answer", "commit_mention": "Commit that names the record", "rule_change": "Proposal of a detection rule", "public_check": "Public check for the vulnerability", "publication": "Publication in the CVE list"}
FRESHNESS = {"stale_republished": "Older change, republished only recently",
             "modification_unverified": "New version; whether the content changed cannot be told",
             "undated_review": "No date known", "future_rejected": "The date lies in the future"}


def age_text(freshness, reference):
    """How old a change is, from its own date. The engine's word "historical" means older than the window of the run, which can be one day."""
    if freshness["status"] not in {"current_priority", "current", "historical"} or not freshness.get("basis_at"):
        return FRESHNESS.get(freshness["status"])
    days = (reference - datetime.fromisoformat(freshness["basis_at"])).total_seconds() / 86400
    return "Changed in the last 7 days" if days <= 7 else "Changed in the last 30 days" if days <= 30 else "Changed more than 30 days ago"


SIDE_BY_SIDE = (("cve-services", "cna_affected"), ("nvd-api", "cpe_ranges"), ("github-api", "affected"), ("osv-api", "affected_events"))
VERSION = re.compile(r"(?<![\w.])\d+(?:\.\d+){1,3}(?:[-.]?[A-Za-z0-9]+)?(?![\w.]*\.\d)")
HOST_PUBLISHER = {"api.github.com": "GitHub", "raw.githubusercontent.com": "GitHub (files)", "api.osv.dev": "OSV.dev",
                  "services.nvd.nist.gov": "NVD", "cveawg.mitre.org": "CVE Program", "api.first.org": "FIRST EPSS",
                  "www.cisa.gov": "CISA", "euvdservices.enisa.europa.eu": "EUVD", "api.msrc.microsoft.com": "Microsoft MSRC", "access.redhat.com": "Red Hat",
                  "ubuntu.com": "Ubuntu", "ftp.suse.com": "SUSE", "gitlab.com": "Exploit-DB"}


def once(changed):
    """The changed fields without the length of a list whose own change is there too. Both values stay in the journal."""
    return set(changed) - ({"references_count"} if "references" in changed else set())


def parse_fields(channel, ident, doc):
    """Re-derive a representation's fields from its captured document, with upstream's own extractors."""
    if channel in X.PUBLISHERS:
        extracted = X.extract(channel, ident, json.dumps(doc).encode())
        return extracted[0] if extracted else None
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
    if field == "details_sha" and isinstance(recorded, str) and len(recorded) == 64 and capture_sha:
        return description(recorded, capture_sha, captures_dir)
    if not isinstance(recorded, str) or not recorded.startswith("sha256:") or not capture_sha:
        return recorded
    blob = Path(captures_dir) / f"{capture_sha}.bin"
    try:
        data = blob.read_bytes()
        if sha256(data) != capture_sha:
            return recorded
        fields = D.extract(channel, ident, data) if channel in D.PUBLISHERS else (receivers.scanner_fields(ident, data) or (None,))[0] if channel == receivers.SCANNER else (X.extract(channel, ident, data) or (None,))[0] if channel in X.PUBLISHERS else parse_fields(channel, ident, json.loads(data))
        value = (fields or {}).get(field)
        text = value if isinstance(value, str) else S.canonical(value)
        if "sha256:" + sha256(text.strip().encode("utf-8")) == recorded:
            return text.strip()
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return recorded


def description(recorded, capture_sha, captures_dir):
    """The advisory description behind its recorded digest: the text is shown only if it reproduces that digest."""
    try:
        data = (Path(captures_dir) / f"{capture_sha}.bin").read_bytes()
        if sha256(data) != capture_sha:
            return recorded
        doc = json.loads(data)
        text = doc.get("details") if isinstance(doc, dict) else None
        if isinstance(text, str) and sha256(text.encode("utf-8")) == recorded:
            return text
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    return recorded


def version_tokens(text):
    return sorted(set(VERSION.findall(text or "")))


def fragment(value, capture_sha, captures_dir, *, channel=None, ident=None, field=None):
    """Excerpt only from the identified record and field; never search a whole catalog."""
    if not capture_sha or not isinstance(value, str) or not 6 <= len(value) <= 200 or value in {"null", "true", "false", "empty"}:
        return None
    try:
        data = (Path(captures_dir) / f"{capture_sha}.bin").read_bytes()
        if sha256(data) != capture_sha:
            return None
        doc = json.loads(data)
        if channel in {"kev-git", "kev-feed"}:
            records = [r for r in doc.get("vulnerabilities", []) if isinstance(r, dict) and r.get("cveID") == ident]
            key = next((k for k, f in S.KEV_FIELDS if f == field), None)
            if len(records) != 1 or key is None or records[0].get(key) != value:
                return None
            # Re-serialize only the matching record, retaining the field name.
            return clean(json.dumps({"cveID": ident, key: value}, ensure_ascii=False), 420)
        if channel == "github-issue":
            body = (doc.get("title") or "") + "\n" + (doc.get("body") or "")
            if ident not in S.identifiers(body) or value not in body:
                return None
            at = body.index(value)
            excerpt = body[max(0, at - 100):at + len(value) + 100]
            ids = S.identifiers(excerpt)
            return clean(excerpt, 420) if ident in ids and not any(i != ident and i.startswith("CVE-") for i in ids) else None
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    # Other channels have a precise locator and hash, not an unscoped excerpt.
    return None


class Builder:
    def __init__(self, pipeline, *, final, run_id=None):
        self.p = pipeline
        self.final = final
        self.run_id = run_id or pipeline.dir.name
        self.state = pipeline.ledger.read()["state"]
        self.captures = pipeline.dir / "captures"
        self.focus_fields = set().union(*(FOCUS_FIELDS[f] for f in pipeline.scope["focus"])) if pipeline.scope["focus"] else set()
        # The records the question is about: the named numbers and the other numbers the sources give them.
        named = set(pipeline.scope["identifiers"])
        self.asked = named | {b for a, b in pipeline.alias.items() if a in named and b} | {a for a, b in pipeline.alias.items() if b in named}
        self.named_groups = list(pipeline.scope.get("publishers") or [])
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
            "fragment": None if name in COMPUTED else fragment(obs["value"], v.get("capture"), self.captures, channel=channel, ident=ident, field=name)}
        return {"role": role, "publisher": PUBLISHER.get(channel, channel), "channel": channel, "record": ident,
                "value": clean(value, MAX_DISPLAY), "value_present": True, "published_at": v.get("published_at"),
                "effective_at": v.get("version_at"), "observed_at": self.retrieved.get(v.get("capture")),
                "url": clean(self.public_url(v, channel, ident) or "", 600), "evidence_ref": ref}

    def recorded(self, oid):
        """Evidence for an observation that is no version of a record, such as an answer in an issue. None without a captured file."""
        obs = self.state["observations"][oid]
        url, _, rest = obs["locator"].partition("#sha256=")
        digest = rest[:64]
        if not re.fullmatch(r"[0-9a-f]{64}", digest) or not url.startswith("https://"):
            return None
        ref, name = "ev:" + oid[4:16], obs["field"]
        publisher = clean(self.state["sources"][obs["source_id"]]["publisher"], 160)
        self.evidence.setdefault(ref, {
            "ref": ref, "observation": oid, "publisher": publisher, "record": obs["record"], "field": name, "field_label": clean(OTHER_FIELD.get(name.split(":")[0], name), 160),
            "recorded_value": obs["value"], "version_at": obs["version_at"], "source_url": clean(url, 600), "locator": clean(obs["locator"], 900), "sha256": digest,
            "retrieved_at": self.retrieved.get(digest), "commit": None, "fragment": None})
        return ref

    def absent_panel(self, role, ident, channel, version):
        return {"role": role, "publisher": PUBLISHER.get(channel, channel), "channel": channel, "record": ident,
                "value": "absent", "value_present": False, "published_at": version.get("published_at"),
                "effective_at": version.get("version_at"), "observed_at": self.retrieved.get(version.get("capture")),
                "url": clean(self.public_url(version, channel, ident) or "", 600), "evidence_ref": None}

    def relevant(self, *fields):
        return bool(self.focus_fields & set(fields)) if self.focus_fields else True

    def answers_question(self, c):
        """Same field, same record and the publications the question names. Anything else is beside the question."""
        fields = {c["field"]} | {self.evidence[p["evidence_ref"]]["field"] for p in c["panels"] if p["evidence_ref"] in self.evidence}
        if stated_severity(c):
            fields.add("severity")          # the text changed what it says about the severity, whatever the severity field shows
        if self.focus_fields and not self.focus_fields & fields:
            return False
        if self.asked and not ({c["record"]} | {p["record"] for p in c["panels"]}) & self.asked:
            return False
        groups, named = {CHANNEL_GROUP.get(p["channel"]) for p in c["panels"]}, set(self.named_groups)
        if len(named) >= 2:
            return (groups <= named and len(groups) >= 2) or named <= groups
        return bool(groups & named) if named else True

    def coverage(self):
        """Per publication: what was read, what was not and why. Taken from the steps the run recorded."""
        p, tried = self.p, {}
        for entry in p.trace:
            group = trace_group(entry)
            if group:
                t = tried.setdefault(group, {"ok": 0, "none": 0, "bad": {}})
                status = entry.get("status")
                if status == "observed":
                    t["ok"] += 1
                elif status in {"no_result", None}:
                    t["none"] += 1
                else:
                    t["bad"][status] = t["bad"].get(status, 0) + 1
                if entry.get("incomplete"):         # it answered, but one of the files it needed did not come
                    why = str(entry["incomplete"])
                    t["bad"][why] = t["bad"].get(why, 0) + 1
        for check in getattr(p, "external_checks", []):
            t = tried.setdefault(check["channel"], {"ok": 0, "none": 0, "bad": {}})
            status = check["status"]
            if status == "observed":
                t["ok"] += 1
            elif status in {"no_match", "no_result", "not_linked"}:
                t["none"] += 1
            else:
                t["bad"][status] = t["bad"].get(status, 0) + 1
        out = []
        for group in list(tried) + [g for g in self.named_groups if g not in tried]:
            t = tried.get(group)
            if group == "issues":
                n = sum(1 for r in p.reports.values() if r.get("observations") and (not self.asked or set(r.get("ids") or []) & self.asked))
                unit = f"{n} {'issue' if n == 1 else 'issues'} read"
            elif group == D.GROUP:
                pages = list(p.agent_pages.values())
                n = 2 * pages.count("changed")
                unit = f"{sum(v in {'changed', 'unchanged', 'new_page'} for v in pages)} pages checked, {pages.count('changed')} changed"
            else:
                n = sum(len([v for v in versions if v.get("fields")]) for (ident, channel), versions in p.obs.items()
                        if CHANNEL_GROUP.get(channel) == group and (not self.asked or ident in self.asked))
                unit = f"{n} {'version' if n == 1 else 'versions'} checked"
            if t is None:
                state, detail = "not_examined", "Not requested in this check"
            else:
                failed = sum(t["bad"].values())
                why = next((text for key, text in BAD_WHY if key in t["bad"]), "retrieval error")
                if why == "request limit reached":
                    why = f"{p.stopped_by()} limit reached"
                if failed and (t["ok"] or n):
                    state, detail = "partly", f"{unit}; {failed} {'request' if failed == 1 else 'requests'} failed: {why}"
                elif failed:
                    state, detail = "not_examined", why[:1].upper() + why[1:]
                elif t["ok"] or n:
                    state, detail = "examined", unit[:1].upper() + unit[1:]
                else:
                    state, detail = "not_found", ("No issues found that name this" if group == "issues" else
                                                  "No linked advisory in the captured records" if group == "cisa-ics" else "Nothing found at this source")
            out.append({"publisher": GROUP_LABEL[group], "state": state, "versions": n, "detail": clean(detail, 200)})
        return out[:24]

    # ---------------------------------------------------------------- comparisons
    def revisions(self):
        out = []
        for key, rev in sorted(self.p.revisions.items()):
            ident, channel = rev["identifier"], rev.get("channel", "advisory-db-git")
            versions = sorted((v for v in self.p.obs.get((ident, channel), []) if v.get("version_at")), key=lambda v: v["version_at"])
            if len(versions) < 2:
                continue
            old, new = versions[-2], versions[-1]
            if rev["version_at"] != new["version_at"]:
                continue        # the engine also keeps older corrections of a CVE record; earlier_steps() shows those with their own two versions
            bracket = self.p.kev_brackets.get(ident, {}) if channel == "kev-git" else {}
            notes = ["The timestamp is when the change was recorded, not when the source decided on it."]
            if bracket.get("note") == "changed" and not bracket.get("adjacent"):
                notes.append(f"The change happened between {bracket['last_old_version_at']} and {bracket['first_new_version_at']}. "
                             "The versions in between were not checked.")
            removed = channel == "kev-git" and new["fields"].get("listed", [None])[0] == "false"
            if removed:
                notes.append("This ID is no longer in the newer version of the catalog, so its other fields are gone as well.")
            for name in (["listed"] if removed else sorted(once(rev["changed"]), key=lambda f: (not self.relevant(f), f))):
                a = self.panel("earlier", old["fields"][name][1]) if name in old["fields"] else self.absent_panel("earlier", ident, channel, old)
                b = self.panel("later", new["fields"][name][1]) if name in new["fields"] else self.absent_panel("later", ident, channel, new)
                out.append({"id": "c:" + sha256(f"rev|{key}|{name}".encode())[:12], "kind": "revision", "result": "changed",
                            "field": name, "field_label": FIELD.get(name, name), "record": ident,
                            "relevant": False,
                            "relation": {"type": "same_record", "directed": True, "label": "Later version of the same record",
                                         "documentation": None, "edge": None},
                            "panels": [a, b], "timing": None, "freshness": age_text(rev["freshness"], self.p.window.reference),
                            "notes": notes, "analysis": None,
                            **({"origin": origin} if name == "references" and (origin := self.origin(rev)) else {})})
        for (ident, channel), versions in sorted(self.p.obs.items()):
            if channel in REVISION_CHANNELS:
                dated = {v["version_at"]: v for v in versions if v.get("version_at")}
                out.extend(self.earlier_steps(ident, channel, [dated[at] for at in sorted(dated)][:-1]))
        return out

    def origin(self, rev):
        """The dated CVE record version that gained the same reference first. A possible origin, never a proven one."""
        found = next(iter(self.p.explanations.get(f"{rev['identifier']}@{rev['version_at']}") or []), None)
        return found and {"record": found["record"], "added": [clean(u, 600) for u in found["added"][:20]], "containers": [clean(c, 80) for c in found["containers"][:8]],
                          "previous_version_at": found["previous_version_at"], "version_at": found["version_at"], "url": clean(found["url"], 600), "captures": found["captures"]}

    def earlier_steps(self, ident, channel, versions):
        """What changed between the older versions that were read, so a value that changed and went back is visible."""
        out = []
        for old, new in zip(versions, versions[1:]):
            differ = {f for f in (set(old["fields"]) | set(new["fields"])) - NON_SUBSTANTIVE if old["fields"].get(f, [None])[0] != new["fields"].get(f, [None])[0]}
            for name in sorted(once(differ), key=lambda f: (not self.relevant(f), f)):
                if old["fields"].get(name, [None])[0] == new["fields"].get(name, [None])[0]:
                    continue
                if name in FIRST_IS_NO_CHANGE and name not in old["fields"]:
                    continue
                a = self.panel("earlier", old["fields"][name][1]) if name in old["fields"] else self.absent_panel("earlier", ident, channel, old)
                b = self.panel("later", new["fields"][name][1]) if name in new["fields"] else self.absent_panel("later", ident, channel, new)
                out.append({"id": "c:" + sha256(f"step|{channel}|{ident}|{old['version_at']}|{new['version_at']}|{name}".encode())[:12], "kind": "revision",
                            "result": "changed", "field": name, "field_label": FIELD.get(name, name), "record": ident, "relevant": False,
                            "relation": {"type": "same_record", "directed": True, "label": "Later version of the same record", "documentation": None, "edge": None},
                            "panels": [a, b], "timing": None, "freshness": None,
                            "notes": ["An earlier step: a newer version of this record was read too.", "The timestamp is when the change was recorded, not when the source decided on it."],
                            "analysis": None})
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
            flipped = edge["id"] in REVERSED
            if flipped:       # the publisher's own site is the source; the engine's timing was measured the other way round
                refs, fu, row = [refs[1], refs[0]], fd, {**row, "timing": None}
            a, b = self.panel("source", refs[0]), self.panel("later", refs[1])
            out.append({"id": "c:" + sha256(("lin|" + row.get("key", row["edge"] + a["record"] + fu + str(a["effective_at"]) + str(b["effective_at"]))).encode())[:12],
                        "kind": "lineage", "result": result, "field": fu, "field_label": FIELD.get(fu, fu), "record": a["record"],
                        "relevant": False,
                        "relation": {"type": "documented_lineage", "directed": True, "label": EDGE_LABEL.get(edge["id"], "One source takes this from the other"),
                                     "documentation": edge["documentation"], "edge": edge["id"]},
                        "panels": [a, b], "timing": TIMING.get(row.get("timing")) if result == "different" else None,
                        "freshness": None, "notes": [],
                        "analysis": {"timing": row["timing"]} if result == "different" and row.get("timing") in TIMING else None})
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
                self.evidence[ref] = {"ref": ref, "observation": oid, "publisher": f"{m['repo']} (GitHub issue #{m['number']})",
                                      "record": obs["record"], "field": obs["field"], "field_label": "GitHub issue observation",
                                      "recorded_value": obs["value"], "version_at": obs["version_at"], "source_url": clean(m["url"], 600),
                                      "locator": clean(obs["locator"], 900), "sha256": m.get("capture"),
                                      "retrieved_at": self.retrieved.get(m.get("capture")), "commit": None,
                                      "fragment": fragment(m["old_value"] if m["shows_old"] else m["new_value"], m.get("capture"), self.captures, channel="github-issue", ident=rev["identifier"])}
                text = {"earlier_value_shown": f"shows the old date {m['old_value']}", "new_value_shown": f"shows the new date {m['new_value']}",
                        "both_values_shown": f"shows both {m['old_value']} and {m['new_value']}",
                        "value_not_found": "neither date appears in the text"}[shown]
                issue = {"role": "b", "publisher": f"{m['repo']} (GitHub issue #{m['number']})", "channel": "github-issue",
                         "record": rev["identifier"], "value": text, "value_present": shown != "value_not_found",
                         "published_at": m.get("created_at"), "effective_at": m.get("updated_at"),
                         "observed_at": self.retrieved.get(m.get("capture")), "url": clean(m["url"], 600), "evidence_ref": ref}
                a = self.panel("a", versions[-1]["fields"]["due_date"][1])
                notes = ["A GitHub issue naming this ID does not prove that its owner takes data from this source."]
                if m.get("persistence_candidate"):
                    notes.append("The issue was opened before the change, is still open and shows only the old date.")
                if m.get("stale_after_revision"):
                    notes.append("The issue was opened after the change and still shows only the old date.")
                out.append({"id": "c:" + sha256(f"men|{key}|{m['url']}".encode())[:12], "kind": "mention", "result": shown,
                            "field": "due_date", "field_label": FIELD["due_date"], "record": rev["identifier"],
                            "relevant": False,
                            "relation": {"type": "compared", "directed": False, "label": "Compared", "documentation": None, "edge": None},
                            "panels": [a, issue], "timing": None, "freshness": None, "notes": notes,
                            "analysis": {"old_value": m["old_value"], "new_value": m["new_value"], "issue_state": m.get("state"),
                                         "created_before_revision": bool(m.get("created_before_revision"))}})
        return out

    def side_by_side(self):
        out = []
        subjects = {}
        for ident in self.p.scope["identifiers"] or sorted(self.p.ids):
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
            tokens = [version_tokens(expand(self.evidence[p["evidence_ref"]]["recorded_value"], self.evidence[p["evidence_ref"]]["sha256"], p["channel"], p["record"], field, self.captures)) for p, field in panels]
            shared = sorted(set(tokens[0]).intersection(*tokens[1:]))
            complete = all(not p["value"].endswith("…") and not p["value"].startswith("sha256:") for p, _ in panels)
            told = {field: expand(self.evidence[p["evidence_ref"]]["recorded_value"], self.evidence[p["evidence_ref"]]["sha256"], p["channel"], p["record"], field, self.captures) for p, field in panels}
            same = "cna_affected" in told and "cpe_ranges" in told and same_limits(told["cna_affected"], told["cpe_ranges"])
            out.append({"id": "c:" + sha256(f"sbs|{root}".encode())[:12], "kind": "side_by_side", "result": "not_directly_comparable",
                        "field": "affected_versions", "field_label": "Affected versions", "record": root,
                        "relevant": False,
                        "relation": {"type": "compared", "directed": False, "label": "Compared", "documentation": None, "edge": None},
                        "panels": [p for p, _ in panels], "timing": None, "freshness": None,
                        "notes": ["Each source writes this in its own format. The values are shown side by side and were not judged equal.",
                                  "This does not say which description is technically correct.", *([SAME_LIMITS] if same else [])],
                        "analysis": {"shared_versions": shared[:40], "complete": complete,
                                     "only_in": [{"role": p["role"], "versions": sorted(set(t) - set(shared))[:40]} for (p, _), t in zip(panels, tokens)]}})
        return out

    # ---------------------------------------------------------------- whole finding
    def supplemental_comparisons(self):
        out = []
        for (ident, channel), versions in self.p.obs.items():
            if channel != "euvd":
                continue
            a = self.p.latest(ident, channel)
            b = self.p.latest(ident, "nvd-api")
            if not a or not b:
                continue
            # Only same CVSS-version vectors are numerical assessments on the same definition.
            for field in ("cvss_v3_vector",):
                names = [name for name in b["fields"] if "cvss31" in name and name.endswith("_vector")]
                if field not in a["fields"] or not names:
                    continue
                other = sorted(names)[0]          # NVD's own assessment when it has one
                supplied = [b["fields"][n][0] for n in names if n != other and b["fields"][n][0] != b["fields"][other][0]]
                notes = ["The sources may make independent assessments. No lineage is inferred."]
                if other == "nvd_cvss31_primary_vector":
                    notes.append("The NVD value is NVD's own assessment." + (f" NVD also shows the score supplied with the CVE record: {supplied[0]}." if supplied else ""))
                av, bv = a["fields"][field][0], b["fields"][other][0]
                aa, bb = cvss_base(av), cvss_base(bv)
                if not aa or not bb:
                    continue
                panels = [self.panel("a", a["fields"][field][1]), self.panel("b", b["fields"][other][1])]
                out.append({"id": "c:" + sha256(f"extra|{ident}|{field}".encode())[:12], "kind": "plain",
                            "result": "not_directly_comparable" if aa[0] != bb[0] else "equal" if av == bv else "different", "field": field, "field_label": FIELD[field],
                            "record": ident, "relevant": False, "relation": {"type": "compared", "directed": False,
                            "label": "Compared", "documentation": None, "edge": None}, "panels": panels, "timing": None,
                            "freshness": None, "notes": notes, "analysis": None})
        return out + self.advisory_scores()

    def advisory_scores(self):
        """The CVSS vector of a GitHub advisory next to the one in the CVE record it names. Two records of one
        vulnerability can carry different scores; without this the difference stays invisible."""
        out = []
        for ghsa, cve in sorted(self.p.alias.items()):
            if not (cve and S.GHSA.fullmatch(ghsa) and S.CVE.fullmatch(cve)):
                continue
            a = next((v for ch in ("advisory-db-git", "github-api") if (v := self.p.latest(ghsa, ch)) and "cvss_v3_vector" in v["fields"]), None)
            b = self.p.latest(cve, "cve-services")
            if not a or not b or "cna_cvssv3_1_vector" not in b["fields"]:
                continue
            (av, ao), (bv, bo) = a["fields"]["cvss_v3_vector"], b["fields"]["cna_cvssv3_1_vector"]
            aa, bb = cvss_base(av), cvss_base(bv)
            if not aa or not bb:
                continue
            out.append({"id": "c:" + sha256(f"alias-cvss|{ghsa}|{cve}".encode())[:12], "kind": "plain",
                        "result": "not_directly_comparable" if aa[0] != bb[0] else "equal" if av == bv else "different", "field": "cvss_v3_vector", "field_label": FIELD["cvss_v3_vector"],
                        "record": cve, "relevant": False, "relation": {"type": "compared", "directed": False,
                        "label": "Compared", "documentation": None, "edge": None}, "panels": [self.panel("a", ao), self.panel("b", bo)],
                        "timing": None, "freshness": None, "analysis": None,
                        "notes": [f"{ghsa} names {cve}. The sources may make independent assessments. No lineage is inferred."]})
        return out

    def build(self):
        p = self.p
        comps = self.revisions() + self.mentions() + self.lineage() + self.side_by_side() + self.supplemental_comparisons()
        for c in comps:
            c["relevant"] = self.answers_question(c)
            c["statement"] = ""                      # written by derive(), from the comparison itself
        comps.sort(key=lambda c: (not c["relevant"], {"revision": 0, "mention": 1, "lineage": 2, "side_by_side": 3, "plain": 4}[c["kind"]],
                                  c["result"] == "equal", c["id"]))
        # Validate every generated candidate before applying the public safety limit.
        dropped = 0
        external = []
        for check in getattr(p, "external_checks", []):
            panels = [self.panel("a", oid) for oid in check["observations"] if oid in self.by_oid]
            external.append({**{k: v for k, v in check.items() if k != "observations"}, "panels": panels})
        used = {pn["evidence_ref"] for c in comps for pn in c["panels"] if pn["evidence_ref"]} | {pn["evidence_ref"] for c in external for pn in c["panels"]}
        inquiry_channels = []
        if self.final and p.scope["mode"] == "inquiry":
            snapshot = p.ledger.read()
            bases = {oid for gap in gap_engine.detect(snapshot) for oid in gap.basis if oid in self.by_oid}
            bases.update(oid for oid, (_, _, _, field) in self.by_oid.items()
                         if field in {"date_added", "vuln_status", "epss_percentage", "listed", "agent_page_date", "agent_page_ai_usage", "agent_change_notes"})
            bases.update(oid for oid, (_, channel, _, field) in self.by_oid.items() if channel == "cve-services" and field == "state")
            bases.update(oid for row in nuggets.find(p.dir, once_per_file(snapshot["state"]))[0] for oid in row["basis"] if oid in self.by_oid)
            # What a question rests on can also be an issue, a commit, an answer or a line of NVD's log. Without these a question had no evidence.
            others = {oid for gap in gap_engine.detect(snapshot) for oid in gap.basis if oid not in self.by_oid and oid in self.state["observations"]}
            others |= {oid for row in receivers.chains(self.state, self.captures) for oid in (s["observation"] for s in row["stations"]) if oid and oid not in self.by_oid}
            for oid in sorted(others):
                if ref := self.recorded(oid):
                    used.add(ref)
                    inquiry_channels.append({"ref": ref, "channel": self.evidence[ref]["publisher"]})
            for oid in sorted(bases):
                panel = self.panel("a", oid)
                used.add(panel["evidence_ref"])
                inquiry_channels.append({"ref": panel["evidence_ref"], "channel": panel["channel"]})
        if self.final:
            # What a story rests on stands in the evidence, for every kind of run.
            result = json.loads((p.dir / "result.json").read_text())
            state = p.ledger.read()["state"]
            for oid in sorted(story.used(story.of_run(result, state, self.captures), state)):
                if oid in self.by_oid:
                    panel = self.panel("a", oid)
                    ref, channel = panel["evidence_ref"], panel["channel"]
                elif ref := self.recorded(oid):
                    channel = self.evidence[ref]["publisher"]
                if ref and ref not in used:
                    used.add(ref)
                    inquiry_channels.append({"ref": ref, "channel": channel})
        evidence = [self.evidence[r] for r in sorted(used)]
        hosts = {}
        for m in p.fetcher.manifest:
            if not m.get("cached"):
                h = hosts.setdefault(m["host"], {"ok": 0, "failed": {}, "search_failed": 0})
                if m["status"] == "observed":
                    h["ok"] += 1
                elif m["path"].startswith("/search/"):
                    if m["status"] != "no_result":
                        h["search_failed"] += 1
                        h["failed"][m["status"]] = h["failed"].get(m["status"], 0) + 1
                else:
                    h["failed"][m["status"]] = h["failed"].get(m["status"], 0) + 1
        sources = [{"publisher": HOST_PUBLISHER.get(h, h), "host": h, "retrieved": v["ok"],
                    "problems": [{"status": k, "count": n} for k, n in sorted(v["failed"].items()) if k != "no_result"]}
                   for h, v in sorted(hosts.items())]
        outcome, _ = self.outcome(comps, hosts)
        # Everything derived (answer, arrows, counts, status) comes from derive(), the same function the
        # validator runs again on the comparisons that pass.
        return derive({"schema": SCHEMA_ID, "run_id": self.run_id, "final": self.final, "origin": "live_research",
                       "outcome": outcome, "evidence_status": "none", "observed_at": p.window.reference.isoformat(),
                       "scope": {"mode": p.scope["mode"], "identifiers": p.scope["identifiers"], "focus": p.scope["focus_labels"],
                                 "keywords": p.scope["keywords"], "examined_records": self.examined(comps),
                                 "window_days": p.window.days, **({"window_hours": h} if (h := getattr(p.window, "hours", None)) else {}), "fields": list(p.scope["focus"]),
                                 "publishers": [GROUP_LABEL[g] for g in self.named_groups], "directed": bool(p.scope.get("directed")),
                                 "records": sorted(self.asked)[:8], "matched": int(getattr(p, "matched", 0) or 0)},
                       "answer": "", "conclusion": None, "comparisons": comps, "records": [], "links": [], "sources": sources,
                       "coverage": self.coverage(),
                       "not_established": self.not_established(comps, hosts, dropped), "open_questions": self.open_questions(),
                       "evidence": evidence, "integrity": None, "review": None, "external_sources": external,
                       **({"publications": told} if self.final and (told := publications(p.publications)) else {}),
                       **({"inquiry_channels": inquiry_channels} if inquiry_channels else {}),
                       "counts": {"requests": p.fetcher.requests, "observations": len(self.state["observations"]),
                                  "comparisons": 0, "different": 0, "equal": 0, "rounds": p.round}})

    def examined(self, comps):
        """The records this result is about. For a product or package search only the records that were compared:
        IDs that merely turned up in a linked page or an issue are not part of the product's result."""
        if not comps:
            return []
        if self.p.scope["mode"] != "keyword":
            # Every record that was asked for, compared or read. An ID that only turned up in a text was not checked.
            compared = {r for c in comps for r in [c["record"], *(pn["record"] for pn in c["panels"])]}
            read = {ident for (ident, _), versions in self.p.obs.items() if versions}
            return sorted((self.asked & set(self.p.ids)) | compared | read)[:MAX_RECORDS]
        return sorted({r for c in comps for r in [c["record"], *(pn["record"] for pn in c["panels"])]})[:MAX_RECORDS]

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
            # What was never asked because the time was over says nothing about a source.
            if p.out_of_time and not any(n for k, n in hard.items() if k != "budget_exhausted"):
                return "timeout", status
            if ok == 0 and hard:
                return ("rate_limited" if hard.get("rate_limited", 0) >= max(hard.values()) else "source_unavailable"), status
            if ok == 0 and any(v["search_failed"] for v in hosts.values()):
                return "source_unavailable", status
            if hard and not self.state["observations"]:
                # One list that answered does not make refusals an absence.
                return ("rate_limited" if hard.get("rate_limited", 0) >= max(hard.values()) else "source_unavailable"), status
            return ("insufficient_evidence" if self.state["observations"] else "no_sources"), status
        # A search that failed leaves part of the question unexamined, even when every record was read.
        if hard or any(v["search_failed"] for v in hosts.values()) or p.stop_reason in {"request_budget", "action_budget"}:
            return "partial", status
        return ("completed" if diff or changed else "no_difference" if equal else "insufficient_evidence"), status

    def open_questions(self):
        """The engine's own open questions (its gap detector on the journal), in fixed English sentences.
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
                elif record and statement.startswith("[silence]"):
                    note("silence", record, None, "versions")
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

        def listed(items):
            return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]

        out = []
        for (kind, record), group in groups.items():
            items, many = group["items"], len(group["items"]) > 1
            subject = next(iter(group["subjects"])) if len(group["subjects"]) == 1 else None
            text = {
                "relation": lambda: f"{'Do' if many else 'Does'} {listed(items)} take {'their' if many else 'its'} data on {record} from this source? That is not proven.",
                "difference": lambda: f"Why do the sources differ on {record}? No explanation was found.",
                "silence": lambda: f"Why does the product list of the CVE record of {record} leave out products that its own text names, and who matches on that list?",
                "consequence": lambda: f"Did the difference on {record} have consequences? That is not proven.",
                "temporal_change": lambda: f"Why {'were' if many else 'was'} {listed(items)} of {record} changed? The source gives no reason.",
                "version_conflict": lambda: f"{listed(items)} of {record} {'have' if many else 'has'} two values with the same timestamp. Which one applies is not known.",
                "expected_temporal": lambda: f"Only one version of {listed(items)} of {record} was found. Whether it was different before is not known.",
                "expected": lambda: f"{listed(items)} of {record} {'were' if many else 'was'} not found.",
            }[kind]()
            out.append({"text": clean(text[0].upper() + text[1:], 4000), "record": record, "subject": subject})
        return out[:MAX_QUESTIONS]

    def not_established(self, comps, hosts, dropped):
        p, out = self.p, []
        out.append("Which source a security team used, and what that team saw or did.")
        out.append("Whether what a source states is technically correct. You see only what it states.")
        kinds = {c["kind"] for c in comps}
        results = {c["result"] for c in comps}
        if "different" in results:
            out.append("Why the sources differ. A source may not be updated yet, may give its own assessment, or may only write it differently.")
        if "revision" in kinds:
            out.append("Why the source changed the record.")
        if "mention" in kinds:
            out.append("Whether the owners of the GitHub issues checked take their data from this source.")
        if "equal" in results:
            out.append("Equal means equal in what was checked. Sources that copy from each other do not count as independent confirmation.")
        if not comps:
            out.append("Nothing to compare does not mean nothing is wrong.")
        for h, v in sorted(hosts.items()):
            if v["search_failed"]:
                n = v["search_failed"]
                out.append(f"{n} follow-up {'search' if n == 1 else 'searches'} at {HOST_PUBLISHER.get(h, h)} failed. Mentions elsewhere may have been missed.")
            bad = {k: n for k, n in v["failed"].items() if k != "no_result"}
            if bad:
                why = "rate limited" if "rate_limited" in bad else f"{p.stopped_by()} limit reached" if set(bad) == {"budget_exhausted"} else "unreachable"
                n = sum(bad.values())
                out.append(f"Not everything was checked at {HOST_PUBLISHER.get(h, h)}: {why} ({n} {'request' if n == 1 else 'requests'}).")
        for cve, b in sorted(p.kev_brackets.items()):
            if b.get("note") == "not_listed":
                looked = b.get("versions_checked", 1)
                out.append(f"{cve} is not in the checked version of the CISA KEV catalog"
                           + (f", nor in the {looked - 1} earlier version{'s' if looked > 2 else ''} that {'were' if looked > 2 else 'was'} checked." if looked > 1 else "."))
            elif b.get("note") == "no_earlier_mirror_version":
                out.append(f"No earlier version of {cve} in the CISA KEV catalog could be retrieved, so whether anything changed before is not known.")
            elif b.get("note") == "unchanged_since_first_version":
                out.append(f"{cve} in the CISA KEV catalog was compared with the version of {b['first_version_at'][:10]}. The versions in between were not checked separately.")
        stop = {"runtime_budget": "time", "request_budget": "request", "action_budget": "action", "round_budget": "research round"}.get(p.stop_reason)
        unread = [c for c in getattr(p, "external_checks", []) if c["status"] == "budget_exhausted"]
        if unread:
            names = sorted({c["publisher"] for c in unread})
            out.append(f"The {p.stopped_by()} limit was reached before {', '.join(names[:-1]) + ' and ' + names[-1] if len(names) > 1 else names[0]} could be read.")
        if stop:
            out.append(f"The check stopped at its {stop} limit. Nothing further was searched.")
        if p.scope["mode"] != "inquiry":          # Agent Discovery lists these one by one in its own report
            missed = {}
            for row in not_followed(p.negatives, p.agenda):
                if row["subject"] not in missed.setdefault(row["reason"], []):
                    missed[row["reason"]].append(row["subject"])
            out.extend(f"Not followed, {low(reason)}: {', '.join(x for x in subjects if x) or 'no name recorded'}." for reason, subjects in sorted(missed.items()))
        if dropped:
            out.append(("One comparison is" if dropped == 1 else f"{dropped} comparisons are")
                       + " not shown: the result would become too large.")
        matched, shown = int(getattr(p, "matched", 0) or 0), len([r for r in self.examined(comps) if r.startswith("CVE-")])
        if matched > shown > 0:
            out.append(f"The search matched {matched} records. The result includes comparisons for {shown}; name a CVE ID or a version for the others.")
        if getattr(p, "keyword_fallback", False):
            out.append("No matching records were modified in the requested period; the search also checked older matching records.")
        out.extend(p.scope.get("not_examined") or [])
        return [clean(x, 4000) for x in out][:256]


# Why the engine left something alone. A kind that is not in this list is bookkeeping, not a missed step.
NOT_FOLLOWED = {"kev_history_not_available": "No earlier version of the CISA KEV entry could be retrieved", "reference_not_followed": "A reference has no https address",
                "skipped_rate_limited": "The source allowed no more requests", "history_cap": "The limit for reading older versions was reached",
                "linked_record_not_addressable": "The linked record has no fixed address that can be read", "undated_representation": "The record has no usable date",
                "relation_claim_cap": "The limit for recorded relations was reached", "category_not_allowed": "This kind of source is not part of the check",
                "document_not_addressable": "The document has no fixed address that can be read", "budget_deferred": "No room left in this run", "kept_for_trace": "Further questions that a Signal Trace of the record asks"}


def not_followed(negatives, agenda):
    """[{reason, subject}]: every step that was planned or possible but not taken, with the reason the engine recorded."""
    rows = [{"reason": clean(NOT_FOLLOWED.get(str(t.get("status")), str(t.get("status") or "")), 300), "subject": clean(t.get("target") or t.get("query") or "", 300)}
            for a in agenda for t in a.get("deferred", []) or []]
    for t in negatives:
        kind, subject = t.get("kind"), t.get("identifier") or t.get("target") or t.get("url")
        if kind in {"discovery_budget_deferred", "discovery_sample_limit", "agent_page_missing"}:
            rows.append({"reason": clean(t.get("detail"), 300), "subject": clean(subject or "NVD listing", 300)})
        elif kind in NOT_FOLLOWED:
            rows.append({"reason": NOT_FOLLOWED[kind], "subject": clean(subject or t.get("detail") or t.get("route") or "", 300)})
    return rows


def publications(found):
    """What was new in the CVE list, how much of it was read, and which publications were looked at further."""
    if not found or not found["listed_commits"]:
        return None
    by_id = {p["id"]: p for p in found["publications"]}
    return {"listed_records": found["listed_records"], "read_records": found["read_records"], "listed_updates": found["listed_commits"], "read_updates": found["read_commits"],
            "cut_off": found["list_cut_off"], "publications": len(by_id),
            "followed": [{"author": clean(p["assigner"], 80), "address": clean(p["address"] or "", 600), "records": len(p["records"]), "lead": p["lead"], "products": [clean(x, 120) for x in p["products"][:5]],
                          "own_product": p["maker"], "critical_open": p["critical_open"], "first_at": p["first_at"]} for p in (by_id[i] for i in found["followed"])]}


def build(pipeline, *, final, run_id=None):
    return Builder(pipeline, final=final, run_id=run_id).build()
