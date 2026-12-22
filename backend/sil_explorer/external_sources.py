"""Bounded publisher adapters in the Explorer layer, never new lineage edges.

Only exact CVE matches are recorded, using the native fetcher/ledger. Index
matches are publication metadata, not exploitation or deployment evidence.
"""
from __future__ import annotations

import csv
import io
import json
import re
import ssl
import http.client
from datetime import datetime

from . import use_ngbse

use_ngbse()
import sil_sources as S  # noqa: E402
from ngbse.public_transport import ApiReply, PinnedHTTPS, Blocked, SOCKET_TIMEOUT  # noqa: E402

PUBLISHERS = {
    "euvd": "EUVD", "msrc": "Microsoft MSRC", "redhat": "Red Hat",
    "ubuntu": "Ubuntu", "suse": "SUSE", "exploitdb": "Exploit-DB",
    "metasploit": "Metasploit", "cisa-ics": "CISA ICS",
}
HOSTS = {"euvdservices.enisa.europa.eu", "api.msrc.microsoft.com", "access.redhat.com",
         "ubuntu.com", "ftp.suse.com", "gitlab.com"}
INDEX_LIMIT = 16 * 1024 * 1024
INDEX_PATHS = {("gitlab.com", "/exploit-database/exploitdb/-/raw/main/files_exploits.csv"),
               ("raw.githubusercontent.com", "/rapid7/metasploit-framework/master/db/modules_metadata_base.json")}

def index_transport(host, path, *, params=(), **kw):
    """Fixed large metadata files only. Native pinned DNS/TLS; no redirect, auth, or exploit files."""
    if (host, path) not in INDEX_PATHS or params:
        return ApiReply("blocked", detail="request_spec_rejected")
    connection = None
    try:
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        connection = PinnedHTTPS(host, port=443, timeout=SOCKET_TIMEOUT, context=context)
        connection.request("GET", path, headers={"Accept": "text/plain, application/json", "Accept-Encoding": "identity",
                                                  "User-Agent": "SIL-Explorer/1", "Connection": "close"})
        r = connection.getresponse()
        if r.status != 200:
            status = "rate_limited" if r.status == 429 else "no_result" if r.status == 404 else "unreachable" if r.status >= 500 else "blocked"
            return ApiReply(status, http_status=r.status)
        mime = (r.getheader("Content-Type") or "").split(";")[0].strip().lower()
        if mime not in {"text/plain", "application/json"} or (r.getheader("Content-Encoding") or "identity").lower() != "identity":
            return ApiReply("error", detail="unexpected_content_type")
        data = r.read(INDEX_LIMIT + 1)
        if not data or len(data) > INDEX_LIMIT:
            return ApiReply("error", detail="capture_size_limit")
        return ApiReply("observed", data, mime, (), 200)
    except Blocked:
        return ApiReply("blocked", detail="dns_non_public_address")
    except (OSError, http.client.HTTPException):
        return ApiReply("unreachable", detail="network_error")
    finally:
        if connection is not None:
            connection.close()


CVE = re.compile(r"CVE-\d{4}-\d{4,}")

# New hosts are not generic proxies: only these literal paths and CVE-shaped parameters.
def allowed(host, path, params=()):
    if host not in HOSTS:
        return False
    if host == "euvdservices.enisa.europa.eu":
        q = dict(params)
        return path == "/api/search" and len(params) == 3 and set(q) == {"text", "page", "size"} and bool(CVE.fullmatch(str(q["text"]))) and str(q["page"]) == "0" and str(q["size"]) == "10"
    if params:
        return False
    patterns = {
        "api.msrc.microsoft.com": r"/sug/v2\.0/en-US/vulnerability/CVE-\d{4}-\d{4,}",
        "access.redhat.com": r"/hydra/rest/securitydata/cve/CVE-\d{4}-\d{4,}\.json",
        "ubuntu.com": r"/security/cves/CVE-\d{4}-\d{4,}\.json",
        "ftp.suse.com": r"/pub/projects/security/csaf-vex/\d{4}/cve-\d{4}-\d{4,}\.json",
        "gitlab.com": r"/exploit-database/exploitdb/-/raw/main/files_exploits\.csv",
    }
    return bool(re.fullmatch(patterns[host], path))


def date(value):
    """Preserve calendar-day precision if the publisher does not supply a timezone."""
    if not isinstance(value, str):
        return None
    if S.iso(value):
        return S.iso(value)
    try:
        if re.match(r"^\d{4}-\d\d-\d\d[T ]", value):
            return S.iso(value[:10])
        return S.iso(datetime.strptime(value, "%b %d, %Y, %I:%M:%S %p").date().isoformat())
    except ValueError:
        return None


def exact(value, ident):
    return isinstance(value, str) and ident in CVE.findall(value)


def extract(channel, ident, raw):
    """Return one exact record's selected fields, publication and version dates."""
    if channel == "exploitdb":
        rows = [r for r in csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))) if exact(r.get("codes"), ident)]
        dates = sorted({d for r in rows if (d := date(r.get("date_published")))})
        versions = sorted({d for r in rows if (d := date(r.get("date_updated")))})
        return ({"publication_dates": dates, "matching_record_count": len(rows)}, dates[0] if dates else None,
                versions[-1] if versions else dates[-1] if dates else None) if rows else None
    doc = json.loads(raw)
    if not isinstance(doc, dict):
        return None
    if channel == "euvd":
        rows = [r for r in doc.get("items", []) if isinstance(r, dict) and exact(r.get("aliases"), ident)]
        if len(rows) != 1:
            return None
        r = rows[0]
        return ({"cvss_v3_vector": r.get("baseScoreVector"), "severity_score": r.get("baseScore"),
                 "references": r.get("references"), "vendor_affected": r.get("enisaIdProduct"),
                 "description": r.get("description")}, date(r.get("datePublished")), date(r.get("dateUpdated")))
    if channel == "redhat":
        if doc.get("name") != ident and doc.get("CVE") != ident:
            return None
        return ({"severity": doc.get("threat_severity"), "vendor_affected": doc.get("affected_release"),
                 "vendor_status": doc.get("package_state"), "required_action": doc.get("mitigation"),
                 "notes": doc.get("statement")}, date(doc.get("public_date")), date(doc.get("last_modified_date") or doc.get("public_date")))
    if channel == "ubuntu":
        if doc.get("id") != ident:
            return None
        return ({"severity": doc.get("priority"), "vendor_affected": doc.get("packages"),
                 "required_action": doc.get("mitigation"), "notes": doc.get("notes")},
                date(doc.get("published")), date(doc.get("updated_at") or doc.get("published")))
    if channel in {"suse", "cisa-ics"}:
        rows = [r for r in doc.get("vulnerabilities", []) if isinstance(r, dict) and r.get("cve") == ident]
        if len(rows) != 1:
            return None
        r, tracking = rows[0], doc.get("document", {}).get("tracking", {})
        return ({"vendor_status": r.get("product_status"), "required_action": r.get("remediations"),
                 "scores": r.get("scores"), "cwes": r.get("cwe"), "notes": r.get("notes")},
                date(tracking.get("initial_release_date")), date(tracking.get("current_release_date")))
    if channel == "msrc":
        if doc.get("cveNumber") != ident:
            return None
        return ({"severity": doc.get("severity"), "severity_score": doc.get("baseScore"),
                 "cvss_v3_vector": doc.get("vectorString"), "cwes": doc.get("cweList"),
                 "customer_action_required": doc.get("customerActionRequired"),
                 "vendor_articles": doc.get("articles"), "description": doc.get("unformattedDescription"),
                 "vendor_status": doc.get("exploited")}, date(doc.get("releaseDate")), date(doc.get("latestRevisionDate")))
    if channel == "metasploit":
        rows = [r for r in doc.values() if isinstance(r, dict) and any(
            x == ident for x in r.get("references", []) if isinstance(x, str))]
        dates = sorted({d for r in rows if (d := date(r.get("disclosure_date")))})
        # The disclosure date is not the module's publication date. Do not label it as such.
        versions = sorted({d for r in rows if (d := date(r.get("mod_time")))})
        return ({"disclosure_dates": dates, "matching_record_count": len(rows)}, None,
                versions[-1] if versions else None) if rows else None
    return None


def plans(ident, refs):
    year = ident.split("-")[1]
    yield "euvd", "euvdservices.enisa.europa.eu", "/api/search", (("text", ident), ("page", 0), ("size", 10))
    yield "msrc", "api.msrc.microsoft.com", "/sug/v2.0/en-US/vulnerability/" + ident, ()
    yield "redhat", "access.redhat.com", "/hydra/rest/securitydata/cve/" + ident + ".json", ()
    yield "ubuntu", "ubuntu.com", "/security/cves/" + ident + ".json", ()
    yield "suse", "ftp.suse.com", f"/pub/projects/security/csaf-vex/{year}/{ident.lower()}.json", ()
    yield "exploitdb", "gitlab.com", "/exploit-database/exploitdb/-/raw/main/files_exploits.csv", ()
    yield "metasploit", "raw.githubusercontent.com", "/rapid7/metasploit-framework/master/db/modules_metadata_base.json", ()
    for ref in sorted(set(refs)):
        m = re.fullmatch(r"https://www\.cisa\.gov/(?:news-events/)?ics-advisories/(icsa-(\d{2})-\d{3}-\d{2}(?:-update-[a-z])?)/?", ref, re.I)
        if m:
            slug = re.sub(r"-update-[a-z]$", "", m[1].lower())
            yield "cisa-ics", "raw.githubusercontent.com", f"/cisagov/CSAF/develop/csaf_files/OT/white/20{m[2]}/{slug}.json", ()
            break


def collect(p):
    """Use only the CVEs already in the question/engine state, remaining native budget."""
    named_sources = set(p.scope.get("publishers", [])) & set(PUBLISHERS)
    if not named_sources and (p.scope.get("focus") or p.scope.get("publishers")):
        return []  # scoped questions retain their explicit source set
    named = [i for i in p.scope["identifiers"] if CVE.fullmatch(i)]
    ids = (named or sorted({i for i in p.ids if CVE.fullmatch(i) and any(k[0] == i for k in p.obs)}))[:3]
    checks = []
    for ident in ids:
        versions = [v for (i, _), vs in p.obs.items() if i == ident for v in vs]
        refs = {u for v in versions for u in (v.get("meta", {}).get("references") or []) if isinstance(u, str)}
        planned = list(plans(ident, refs))
        for channel in PUBLISHERS:
            if named_sources and channel not in named_sources:
                continue
            route = next((r for r in planned if r[0] == channel), None)
            state = {"channel": channel, "publisher": PUBLISHERS[channel], "record": ident,
                     "status": "not_examined", "detail": "No applicable dated release or advisory reference", "observations": []}
            checks.append(state)
            if route is None:
                continue
            if not p.can_act():
                state["detail"] = "Research budget exhausted"
                continue
            _, host, path, params = route
            cap = None
            try:
                cap = p.fetcher.get(host, path, params, accept={"application/json", "text/plain"})
                state.update(status=cap.status, detail=cap.detail or cap.status)
                if cap.status != "observed":
                    continue
                extracted = extract(channel, ident, cap.body)
                if not extracted:
                    state.update(status="no_match", detail="No exact CVE match in the checked response")
                    continue
                fields, published, version = extracted
                fields = {k: v for k, v in fields.items() if v is not None}
                if not version or not fields:
                    state.update(status="undated", detail="Exact record found without a usable version date")
                    continue
                source = p.source(cap.url, PUBLISHERS[channel], channel)
                aid = p.reserve(source, f"{PUBLISHERS[channel]} record for {ident}")
                rep = S.Representation(ident, channel, channel, cap.url, PUBLISHERS[channel], version, fields,
                                       cap.sha256, cap.url, published_at=published, meta={"pointer": ident})
                status, observations = p.finish(aid, cap.status, [rep])
                state.update(status=status, detail="Exact record captured; no propagation inferred", observations=observations)
            except (ValueError, KeyError, TypeError, AttributeError, UnicodeError, csv.Error):
                state.update(status="parse_error", detail="Response did not match the adapter contract")
    return checks
