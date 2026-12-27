"""What a running check can already tell: which source it reads now, and what was found so far.

Everything here is read from values the run has recorded. It is a preview, not a result: nothing is concluded, and
the final report is built and checked separately.
"""
from __future__ import annotations

import re

from . import agent_docs as D
from . import external_sources as X
from .conclude import clean, en_date, low

MAX_FOUND = 60
IDENT = re.compile(r"(?:CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})", re.I)
HOSTS = {"services.nvd.nist.gov": "NVD", "cveawg.mitre.org": "the CVE Program", "api.osv.dev": "OSV.dev", "api.first.org": "FIRST EPSS",
         "www.cisa.gov": "the CISA list of exploited vulnerabilities", "euvdservices.enisa.europa.eu": "EUVD",
         "api.msrc.microsoft.com": "Microsoft MSRC", "access.redhat.com": "Red Hat", "ubuntu.com": "Ubuntu", "ftp.suse.com": "SUSE", "gitlab.com": "Exploit-DB", "vulnerability.circl.lu": "CIRCL"}


def reading(host, path, params=()):
    """One line about the request that starts now. The words of a search are not repeated here."""
    values = " ".join(str(v) for _, v in params)
    found = IDENT.search(path + " " + values)
    about = f" for {found[0] if found[0][:4] == 'GHSA' else found[0].upper()}" if found else ""
    page = next((r for r, (_, repo, name) in D.WATCH.items() if repo in path and (name in path or name in values)), None)
    if page:
        return clean(f"Reading {D.PUBLISHERS[D.WATCH[page][0]]}", 160)
    if (host, path) in X.INDEX_PATHS:
        return "Reading the Metasploit list" if "metasploit" in path else "Reading the Exploit-DB list"
    if host == "services.nvd.nist.gov":
        return clean(f"Reading NVD{about}. NVD limits how often it can be asked, so this can take a moment", 160)
    if host in HOSTS:
        return clean(f"Reading {HOSTS[host]}{about}", 160)
    if path.startswith("/search/"):
        return clean(f"Searching public GitHub {'issues' if 'issues' in path else 'commits'}{about}", 160)
    if "nvd-data-overrides" in path:
        return clean(f"Reading the version data for a scanner{about}", 160)
    if "nuclei-templates" in path:
        return clean(f"Looking for a public check{about}", 160)
    if "kev-data" in path:
        return "Comparing versions of the CISA list of exploited vulnerabilities"
    if "cvelistV5" in path:
        return clean(f"Reading the history of the CVE record{about}", 160)
    if "advisor" in path or "advisor" in values:
        return clean(f"Reading GitHub advisories{about}", 160)
    return "Reading a public page on GitHub"


def highlights(p):
    """(texts, total): what stands out in the values recorded so far, the most pressing first."""
    exploited, pages, differ, changed = [], [], [], []
    seen = set()
    for (ident, channel), versions in p.obs.items():
        if channel not in {"kev-feed", "kev-git"} or ident in seen or not versions:
            continue
        fields = max(versions, key=lambda v: str(v.get("version_at") or "")).get("fields") or {}
        value = lambda name: (fields.get(name) or [None])[0]  # noqa: E731
        if value("listed") != "true":
            continue
        seen.add(ident)
        due, name = value("due_date"), value("vulnerability_name")
        passed = bool(due) and due < p.window.reference.date().isoformat()
        exploited.append(f"{ident} is on the CISA list of exploited vulnerabilities{f' ({name})' if name else ''}"
                         + (f". Due date {en_date(due)}{', which has passed' if passed else ''}" if due else ""))
    for record, state in getattr(p, "agent_pages", {}).items():
        if state == "changed":
            publisher, page = D.PUBLISHERS[D.WATCH[record][0]], record.split(":", 1)[1].replace("-", " ")
            pages.append(f"{publisher} changed" + ("" if page in publisher.lower() else f": page “{page}”"))
    for d in p.differences.values():
        differ.append(f"Two sources show a different {low(str(d.get('field', 'value')).replace('_', ' '))} for {d.get('identifier') or d.get('record') or 'one record'}")
    for rev in p.revisions.values():
        names = sorted(rev.get("changed") or [])
        changed.append(f"{rev['identifier']} was changed at its source: {', '.join(n.replace('_', ' ') for n in names[:3])}{f' and {len(names) - 3} more' if len(names) > 3 else ''}")
    out = list(dict.fromkeys(clean(x, 240) for x in exploited + differ + pages + changed))
    return out[:MAX_FOUND], len(out)
