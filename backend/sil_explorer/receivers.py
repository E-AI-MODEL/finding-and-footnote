"""Who takes a vulnerability up after the records: the data a scanner is built from, public checks and detection rules.

Three public sources, each read with one small and exact request:
  scanner  `anchore/nvd-data-overrides`, one JSON file per CVE (CC0). Anchore writes it for records that NVD has not analysed, and
           Grype's database build applies it (`overrides_enabled` in grype-db). The file states which version of the CVE record it was
           built from, so whether it can hold a later correction is read and never estimated;
  check    `projectdiscovery/nuclei-templates` (MIT): since when a public check for this CVE exists, from the dates of its versions;
  rules    pull requests of four publishers of detection rules that name the CVE. The text of a rule or a check is never fetched, so a rule
           whose proposal does not name the CVE stays unseen. The words are therefore "found", never "none exists".

A changed version list asks the scanner file through its own gap and seed. Rules and checks become one row of the chain, with the day
on which CISA listed the record next to them. Everything shown is read back from the journal and the captured files.
"""
from __future__ import annotations

import json
import re
from datetime import date

from . import fixes as F
from . import use_ngbse
from .conclude import clean, en_date, sha256
from .fixes import FOLLOWED_BACK

use_ngbse()
import sil_sources as S  # noqa: E402

CVE = re.compile(r"CVE-\d{4}-\d{4,}")
SCANNER, SCANNER_NAME = "anchore", "Anchore, the version data for Grype"
SCANNER_REPO, CHECK_REPO = "anchore/nvd-data-overrides", "projectdiscovery/nuclei-templates"
RULES = {"SigmaHQ/sigma": "Sigma", "elastic/detection-rules": "Elastic detection rules", "splunk/security_content": "Splunk Security Content", "Azure/Azure-Sentinel": "Microsoft Sentinel content"}
SCANNER_LOOKUPS, FOLLOWED, NAMED, PER_REPO, PAGE = 3, 3, 5, 2, 100       # files per run, records of the window, CVEs in one proposal, proposals shown per publisher, versions per request
# A proposal counts as a rule when its title or its labels say so. An update of a dependency also names a CVE.
RULE = re.compile(r"\brules?\b|\bdetect|\bhunting\b|\banalytics?\b|\bstor(?:y|ies)\b", re.I)
OTHER = re.compile(r"dependenc|\bbump\b", re.I)
FIELD = re.compile(r"(rule_change|public_check):([\w.-]+/[\w.-]+)(?:#(\d{1,9}))?")
PLAIN = "It shows who took the vulnerability up and when, not a step where a change stopped."


# ---------------------------------------------------------------- the file a scanner is built from
def scanner_path(ident):
    return f"/{SCANNER_REPO}/main/data/{ident.split('-')[1]}/{ident}.json"


def scanner_allowed(path, params=()):
    m = re.fullmatch(rf"/{SCANNER_REPO}/main/data/(\d{{4}})/CVE-(\d{{4}})-\d{{4,}}\.json", path)
    return bool(m and m[1] == m[2] and not params)


def scanner_fields(ident, raw):
    """(fields, the version of the CVE record it was built from), or None when it is not about this record."""
    doc = json.loads(raw)
    note = doc.get("_annotation") or {}
    if note.get("cve_id") != ident or not S.iso(note.get("modified")):
        return None
    ranges = S.nvd_fields({"configurations": (doc.get("cve") or {}).get("configurations")})["cpe_ranges"]
    return ({"scanner_ranges": ranges, "scanner_reason": note.get("reason")}, S.iso(note["modified"])) if ranges else None


def scanner_task(gap, state, basis):
    """What a changed version list asks next: does the file that a scanner is built from hold the change?"""
    seen = [state["observations"][r] for r in gap.basis if r in state["observations"]]
    if gap.type != "temporal_change" or not seen or seen[0]["field"] != "cna_affected" or not CVE.fullmatch(seen[0]["record"]):
        return []
    return [{"kind": "scanner-data", "target": seen[0]["record"], "gap_id": gap.id, "basis": basis, "priority": 1, "reason": "Does the version data of a scanner hold this change?"}]


def ask_scanner(p, task):
    cve, key = task["target"], ("scanner-data", task["target"])
    if key in p.done or not p.can_act() or sum(isinstance(k, tuple) and k[0] == key[0] for k in p.done) >= (FOLLOWED_BACK if p.scope["mode"] == "nuggets" else SCANNER_LOOKUPS):
        return None
    p.done.add(key)
    path, reps = scanner_path(cve), []
    source = p.source(f"https://github.com/{SCANNER_REPO}", SCANNER_NAME, SCANNER)
    aid = p.reserve(source, f"Scanner version data: {cve}", p.seed_for(task.get("gap_id"), f"Does the version data that Grype gets for {cve} hold the changed versions?", source))
    cap = p.fetcher.get("raw.githubusercontent.com", path, accept={"text/plain", "application/json"})
    status = cap.status
    try:
        if found := scanner_fields(cve, cap.body) if status == "observed" else None:
            reps = [S.Representation(cve, SCANNER, SCANNER, cap.url, SCANNER_NAME, found[1], found[0], cap.sha256, cap.url, meta={"pointer": cve})]
    except (ValueError, KeyError, TypeError, AttributeError):
        status = "error"
    status, ids = p.finish(aid, "no_result" if status == "observed" and not reps else status, reps)
    p.trace.append({"round": p.round, "task": "scanner-data", "route": SCANNER, "target": cve, "attempt": aid, "status": status, "observations": len(ids), "reason": task["reason"]})
    return status


# ---------------------------------------------------------------- rules and checks
def _day(value):
    return str(value or "")[:10]


def proposals(doc, ident=None):
    """The pull requests in one answer that propose or change a rule: [(repository, number, CVEs, opened, state)]."""
    out = []
    for row in (doc.get("items") if isinstance(doc, dict) else None) or []:
        try:
            m = re.fullmatch(r"https://github\.com/([\w.-]+/[\w.-]+)/pull/(\d{1,9})", str(row["html_url"]))
            repo = next((r for r in RULES if m and r.lower() == m[1].lower()), None)
            title, labels = str(row.get("title") or ""), " ".join(str(x.get("name")) for x in row.get("labels") or [])
            named = sorted({x.upper() for x in re.findall(CVE.pattern, f"{title}\n{row.get('body') or ''}", re.I)})
            opened, merged = S.iso(row.get("created_at")), S.iso((row.get("pull_request") or {}).get("merged_at"))
            bot = (row.get("user") or {}).get("type") == "Bot"
        except (KeyError, TypeError, AttributeError):
            continue
        if not repo or not opened or bot or OTHER.search(f"{title} {labels}") or not RULE.search(f"{title} {labels}"):
            continue
        # A collection that names many records says little about each of them, unless its title names this one.
        kept = [c for c in named if (ident is None or c == ident) and (len(named) <= NAMED or c in title.upper())]
        if kept:
            out.append((repo, int(m[2]), kept, opened, f"merged {merged}" if merged else "open" if row.get("state") == "open" else "closed"))
    return out


def _search(p, words, query, ident=None, page=1):
    """One page of the four publishers. Each proposal gets an observation with the day it was opened."""
    source = p.source("https://api.github.com/search/issues#detection-rules", "Publishers of detection rules (GitHub)", "github-search")
    aid = p.reserve(source, words if page == 1 else f"{words} (page {page})")
    params = [("q", " ".join([query, "is:pr", *(f"repo:{r}" for r in RULES)])), ("per_page", PAGE)]
    if page > 1:
        params.append(("page", page))
    cap = p.fetcher.get("api.github.com", "/search/issues", params)
    found, extra, total, more, incomplete = [], [], 0, False, False
    try:
        doc = cap.json() if cap.status == "observed" else {}
        found = proposals(doc, ident)
        total = int(doc.get("total_count") or 0)
        incomplete = bool(doc.get("incomplete_results")) or len(doc.get("items") or []) < max(0, min(PAGE, total - (page - 1) * PAGE))
        more = total > page * PAGE
    except (ValueError, TypeError, AttributeError):
        incomplete = True
    for repo, number, named, opened, state in found:
        for cve in named:
            field = f"rule_change:{repo}#{number}"
            extra.append(("obs:" + sha256("|".join([aid, cve, field, state]).encode())[:32], cve, field, state, opened, f"{cap.url}#sha256={cap.sha256}"))
    status, ids = p.finish(aid, "no_result" if cap.status == "observed" and not extra else cap.status, [], extra)
    p.trace.append({"round": p.round, "task": "detections", "route": "rules", "target": ident or "recent", "attempt": aid, "status": status, "observations": len(ids), "reason": "Did a publisher of detection rules take it up?"})
    # Only an exact CVE can use a second page. Each page has its own attempt and capture.
    if more and ident and page == 1 and not incomplete and p.can_act():
        found += _search(p, words, query, ident, page=2)
    elif more or incomplete or (page > 1 and cap.status != "observed"):
        detail = (f"{total} pull requests match; only {page * PAGE} were read" if more and not incomplete
                  else f"Detection rule search page {page} was incomplete or unavailable")
        p.negatives.append({"kind": "discovery_sample_limit", "identifier": "Publishers of detection rules", "detail": detail})
    return found


def _check(p, cve):
    """Since when does a public check exist? The dates of the versions of one file; the file itself is not read."""
    path = f"http/cves/{cve.split('-')[1]}/{cve}.yaml"
    source = p.source(f"https://github.com/{CHECK_REPO}", "Nuclei templates", "nuclei")
    aid = p.reserve(source, f"Public check: {cve}")
    cap = p.fetcher.get("api.github.com", f"/repos/{CHECK_REPO}/commits", [("path", path), ("per_page", PAGE)])
    try:
        rows = cap.json() if cap.status == "observed" else []
        dates = sorted(d for r in rows if (d := S.iso(((r.get("commit") or {}).get("committer") or {}).get("date"))))
    except (ValueError, TypeError, AttributeError):
        rows, dates = [], []
    extra = []
    if dates:
        value = "at the latest" if len(rows) >= PAGE else "since"
        extra = [("obs:" + sha256("|".join([aid, cve, value]).encode())[:32], cve, f"public_check:{CHECK_REPO}", value, dates[0], f"{cap.url}#sha256={cap.sha256}")]
    status, ids = p.finish(aid, "no_result" if cap.status == "observed" and not extra else cap.status, [], extra)
    p.trace.append({"round": p.round, "task": "detections", "route": "nuclei", "target": cve, "attempt": aid, "status": status, "observations": len(ids), "reason": "Does a public check for it exist?"})
    return bool(dates)


def _of_one(p, cve):
    found = _search(p, f"Detection rules that name {cve}", f'"{cve}"', cve)
    return bool(p.can_act() and _check(p, cve)) or bool(found)


def ask_detections(p, target):
    """For one record: its rules and its check. For Discovery: the proposals of the window, and the records behind the newest of them."""
    key = ("detections", target)
    if key in p.done or not p.can_act():
        return
    p.done.add(key)
    if target != "recent":
        if _of_one(p, target):
            F.listing(p, True)          # CISA's list says what the day of a rule means
        return
    found = _search(p, "Detection rules proposed in this window", f'"CVE-{p.window.reference.year}" created:>={p.window.start:%Y-%m-%d}')
    if found:
        F.listing(p, True)
    listed = _listed(*F._captured(p.ledger.read()["state"], p.dir / "captures", F.KEV_CHECK))
    about = {}
    for repo, _, named, opened, _ in found:
        for cve in named:
            about.setdefault(cve, []).append((opened, repo))
    order = sorted(about, key=lambda c: (c in listed["days"], -len({r for _, r in about[c]}), -date.fromisoformat(_day(max(about[c])[0])).toordinal(), c))
    for cve in order[:FOLLOWED]:
        p.track(cve, "a publisher of detection rules took it up")
        p.lookup("cve", cve, reason="What does the record say, and since when is it public?")
        if p.can_act():
            _of_one(p, cve)         # the window holds only the newest proposals; which one was first, the search for the record says
    if order[FOLLOWED:]:
        p.negatives.append({"kind": "discovery_sample_limit", "identifier": "Publishers of detection rules", "detail": f"Rules for {len(order)} records were proposed; {len(order) - FOLLOWED} were not followed: {', '.join(order[FOLLOWED:][:20])}"})


# ---------------------------------------------------------------- the row of the chain
def _listed(feed, digest):
    """{"days": {record: day on which CISA listed it}, "of": date of that list, "sha256": hash of the captured list}."""
    rows = (feed.get("vulnerabilities") if isinstance(feed, dict) else None) or []
    return {"days": {str(v.get("cveID")): _day(v.get("dateAdded")) for v in rows if isinstance(v, dict)}, "of": _day(feed.get("dateReleased")) if rows else "", "sha256": digest or ""}


def _between(first, later):
    days = (date.fromisoformat(later) - date.fromisoformat(first)).days
    return "on the day" if days == 0 else f"{abs(days)} {'day' if abs(days) == 1 else 'days'} {'before' if days > 0 else 'after'}"


def chains(state, captures, only=None):
    """One row per record for which a rule or a check was found, its stations in the order of their days. Shaped like chain.build."""
    from .chain import _station
    found = {}
    for oid, o in state["observations"].items():
        if m := FIELD.fullmatch(o["field"]):
            found.setdefault(o["record"], {})[(m[1], m[2], m[3])] = (oid, o)          # two searches can give the same proposal
    if not found:
        return []
    kev, records, out = _listed(*F._captured(state, captures, F.KEV_CHECK)), F._versions(state, captures), []
    for cve, rows in sorted(found.items()):
        if CVE.fullmatch(cve) is None or (only is not None and cve not in only):
            continue
        # A record of the window that was not followed is named in the limits of the run, without a row of its own.
        if cve not in records:
            continue
        doc = records[cve][-1]
        stations, rules, check = [], {}, None
        if published := _day((doc[1].get("cveMetadata") or {}).get("datePublished")):
            stations.append({**_station("N05", "CVE record", cve, "names", f"Published on {en_date(published)}", url=f"https://www.cve.org/CVERecord?id={cve}"), "version_at": published, "sha256": doc[2]})
        for (kind, repo, number), (oid, o) in sorted(rows.items(), key=lambda r: r[1][1]["version_at"]):
            day = _day(o["version_at"])
            if kind == "public_check":
                check = day
                url = f"https://github.com/{repo}/commits/main/http/cves/{cve.split('-')[1]}/{cve}.yaml"
                stations.append(_station("N10", "Nuclei, public check", cve, "names", f"{'Existed on ' if o['value'] == 'at the latest' else 'Exists since '}{en_date(day)}", o, oid, url))
                continue
            rules.setdefault(repo, []).append((day, o["value"]))
            if len(rules[repo]) > PER_REPO:
                continue
            merged = _day(o["value"].removeprefix("merged ")) if o["value"].startswith("merged ") else None
            told = f"Rule proposed on {en_date(day)}, " + (f"taken in on {en_date(merged)}" if merged else "not taken in yet" if o["value"] == "open" else "closed without being taken in")
            stations.append(_station("N13", f"{RULES[repo]} (pull request #{number})", cve, "names", told, o, oid, f"https://github.com/{repo}/pull/{number}"))
        on_list = kev["days"].get(cve)
        if on_list:
            stations.append({**_station("N08", "CISA KEV feed (cisa.gov)", cve, "names", f"Listed on {en_date(on_list)}", url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"), "version_at": on_list, "sha256": kev["sha256"]})
        elif kev["of"]:
            stations.append({**_station("N08", "CISA KEV feed (cisa.gov)", cve, "not_comparable", f"Not on the list of {en_date(kev['of'])}", url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"), "version_at": kev["of"], "sha256": kev["sha256"]})
        stations.sort(key=lambda s: str(s["version_at"]))
        first = min((day, repo) for repo, days in rules.items() for day, _ in days) if rules else None
        names = [RULES[r] for r in RULES if r in rules]
        taken = [RULES[r] for r in RULES if any(v.startswith("merged ") for _, v in rules.get(r, []))]
        title = (f"{F._list(names)} took up {cve}: the earliest proposal found is of {en_date(first[0])}" if first else f"A public check for {cve} exists since {en_date(check)}")
        title += (f", {_between(first[0] if first else check, on_list)} {'that ' if (first[0] if first else check) == on_list else ''}CISA listed it" if on_list else f". CISA's list of {en_date(kev['of'])} does not hold it" if kev["of"] else "") + "."
        ask = None
        if first and not on_list and kev["of"]:
            ask = (f"Is {cve} used in attacks? {F._list(names)} proposed a rule for it from {en_date(first[0])}, and CISA's list of {en_date(kev['of'])} does not hold it.",
                   "Read in the pull requests what their authors saw, and look at CISA's list again in a few days.")
        elif first and not taken:
            ask = (f"When is a rule for {cve} published? {F._list(names)} proposed one from {en_date(first[0])}, and none of the proposals found was taken in yet.", "Look at the pull requests again, and search the published rules for this number: a rule can name it where its proposal did not.")
        out.append({"record": cve, "label": "Rules and checks", "subject": "detection", "gap": None, "comparison_ids": [], "stations": stations, "party": None, "effect": None, "terms": [cve, None],
                    "ordinary": PLAIN, "phenomena": [], "title": clean(title, 400), "ask": ask,
                    "key": sha256("|".join([cve, "detection", *(s["publisher"] + s["value"] for s in stations)]).encode())[:12]})
    return out
