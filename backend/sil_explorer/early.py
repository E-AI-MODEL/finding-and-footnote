"""Early news: what somebody has just put down, and the usual lists do not hold.

Two kinds, both decided on the captured CVE record:
  attacked  the record itself says that the vulnerability is used in attacks. CISA's list of such vulnerabilities is read next to it:
            when it holds the record, that confirms it; when it does not, the reader knows something that the list does not tell;
  fresh     a maker whose products stand on CISA's list ten times or more has just published a critical vulnerability of its own. Who
            counts as large is therefore a number that CISA gives, not a choice of ours.

Where to look: one exact NVD search for "exploited in the wild", one NVD search for the critical records of the window, and the records
that stood in the commits that were read anyway. Those only point. `validate.py` builds every row again from the captures.
It says who wrote what and when. It does not say that this app was the first, and it does not check whether an attack took place.
"""
from __future__ import annotations

import json
import re

from . import fixes as F
from .conclude import clean

LARGE, ATTACKED, FRESH, GROUPS, RECENT = 10, 10, 8, 3, 14        # entries on CISA's list, records followed of each kind, makers shown, days
SAID = re.compile(r"\bexploited in the wild\b|\bexploitation in the wild\b|\bactively (?:being )?exploited\b|\bactive exploitation\b|\bunder active attack\b|\bexploits? (?:\S+ )?exists? in the wild\b"
                  r"|\bexploited (?:as|in) (?:a )?zero[- ]day|\b(?:used|exploited) in (?:limited |targeted )*attacks\b", re.I)
# The careful formula of Apple and Meta. It is repeated as carefully: "may".
HEDGED = re.compile(r"\baware of (?:a report|reports?|information|indications?)\b[^.]{0,80}\b(?:may|might) have been (?:actively )?exploited\b|\b(?:may|might) have been (?:actively )?exploited (?:in the wild|in an? \w+|against)", re.I)
SURE = re.compile(r"\bas exploited in the wild\b", re.I)        # the fixed formula of the CVE Program, whatever else the sentence holds
NOT = re.compile(r"\b(?:no|not|never|unaware|without|nor|neither|isn't|wasn't|hasn't|cannot|if|whether|could be|may be|might be|can be|potentially|likely to be|to prevent|risk of|any)\b(?:\W+\w+){0,8}?\W+(?:exploit|active|attack|use|under)", re.I)
SENTENCE = re.compile(r"(?<=[.!?])\s+|\n+")
MARK = re.compile(r"^Just published by a large maker: (CVE-\d{4}-\d{4,})$")


def attacked(ident, doc):
    """(the sentence in which this record says that it is used in attacks, whether it says so without "may"), or None. A denial, a condition or a word about another record does not count."""
    cna = (doc.get("containers") or {}).get("cna") or {}
    for text in [*F._texts(doc)[1:], *(x.get("value") for x in cna.get("exploits") or [] if isinstance(x, dict))]:
        for sentence in SENTENCE.split(re.sub(r"<[^>]+>", " ", str(text or ""))[:20000]):
            said, named = SAID.search(sentence), set(F.CVE.findall(sentence))
            if said and (SURE.search(sentence) or (not NOT.search(sentence) and (not named or ident in named))):
                return re.sub(r"\s+", " ", sentence).strip(), True
            if HEDGED.search(sentence) and not re.search(r"\b(?:not|no|unaware)\b", sentence, re.I):
                return re.sub(r"\s+", " ", sentence).strip(), False
    return None


def plain(name):
    """A maker's name without its legal form, to compare one source with another."""
    return re.sub(r"[^a-z0-9]", "", re.sub(r"\b(?:inc|llc|ltd|corp|corporation|company|foundation|software|systems|project|gmbh)\b\.?", "", str(name).lower()))


def large(feed):
    """{plain name: (name, entries)} of the makers that CISA lists at least ten times."""
    count, names = {}, {}
    for v in (feed or {}).get("vulnerabilities") or []:
        if isinstance(v, dict) and (key := plain(v.get("vendorProject") or "")):
            count[key] = count.get(key, 0) + 1
            names.setdefault(key, str(v["vendorProject"]))
    return {k: (names[k], n) for k, n in count.items() if n >= LARGE}


def _own(sender, makers):
    """The large maker behind an address such as psirt@adobe.com, or None."""
    labels = str(sender).rpartition("@")[2].lower().split(".")
    return next((k for k in makers if k in labels), None)


# ---------------------------------------------------------------- where to look
def _search(p, name, params):
    if not p.can_act():
        return []
    cap = p.fetcher.get("services.nvd.nist.gov", F.SEARCH, params)
    p.finish(p.reserve(p.source("https://services.nvd.nist.gov" + F.SEARCH, "NVD CVE API 2.0", "nvd"), name), "no_result" if cap.status == "observed" else cap.status, [])
    try:
        rows = [r["cve"] for r in cap.json().get("vulnerabilities") or []] if cap.status == "observed" else []
        return [c for c in rows if F.CVE.fullmatch(str(c.get("id")))]
    except (ValueError, KeyError, TypeError, AttributeError):
        return []


def _read_already(p):
    """Records that stood whole in a commit that this run has read."""
    import sil_publications as B
    for cap in list(p.fetcher.cache.values()):
        if cap.status == "observed" and "/cvelistV5/commits/" in cap.url:
            try:
                for file in cap.json().get("files") or []:
                    text = B.rebuilt(file) if "xploit" in str(file.get("patch")) else None
                    doc = json.loads(text) if text else {}
                    ident = (doc.get("cveMetadata") or {}).get("cveId")
                    if ident and attacked(ident, doc):
                        yield ident
            except (ValueError, KeyError, TypeError, AttributeError):
                continue


def notice(p):
    import sil_sources as S
    stamp = lambda t: t.replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")      # noqa: E731
    window = [("pubStartDate", stamp(p.window.start)), ("pubEndDate", stamp(p.window.reference))]
    said = [c for words in ("exploited in the wild", "may have been exploited") for c in
            _search(p, f"records that say they are used in attacks: {words}", [("keywordSearch", words), ("keywordExactMatch", ""), *window, ("resultsPerPage", 100)])]
    said = [c["id"] for c in sorted(said, key=lambda c: str(c.get("published")), reverse=True) if any(SAID.search(t) or HEDGED.search(t) for d in c.get("descriptions") or [] for t in [str(d.get("value"))])]
    said = list(dict.fromkeys([*said, *_read_already(p)]))
    for n, cve in enumerate(said[:ATTACKED]):
        p.track(cve, "the record says that it is used in attacks")
        p.pending += [{"kind": "lookup", "route": r, "target": cve, "priority": 0, "reason": "What does the record say about attacks, and who follows?"} for r in ("cve", *(("nvd",) if n < F.CHECKED else ()))]
    feed = p.fetcher.get(*S.KEV_FEED, []) if p.can_act() else None
    try:
        makers = large(feed.json()) if feed is not None and feed.status == "observed" else {}
    except (ValueError, TypeError, AttributeError):
        makers = {}
    found = {}
    for c in _search(p, "critical records of the window", [("cvssV3Severity", "CRITICAL"), *window, ("resultsPerPage", 200)]) if makers else []:
        if (key := _own(c.get("sourceIdentifier"), makers)) and c["id"] not in said:
            found.setdefault(key, []).append(c["id"])
    # The newest of each maker first, so that one large bulletin leaves room for another maker.
    turns = [ids[-1 - n] for n in range(max(map(len, found.values()), default=0)) for ids in found.values() if n < len(ids)]
    source = p.source("https://services.nvd.nist.gov" + F.SEARCH, "NVD CVE API 2.0", "nvd")
    for cve in turns[:FRESH]:
        if not p.can_act():
            break
        p.finish(p.reserve(source, f"Just published by a large maker: {cve}"), "no_result", [])
        p.track(cve, "a large maker has just published it as critical")
        p.pending.append({"kind": "lookup", "route": "cve", "target": cve, "priority": 0, "reason": "What does the maker say about it?"})
    p.negatives += [{"kind": "discovery_sample_limit", "identifier": name, "detail": f"{len(rows)} {what}; {len(rows) - most} were not followed"}
                    for name, rows, most, what in (("Used in attacks", said, ATTACKED, "records say that they are used in attacks"), ("Critical records of large makers", turns, FRESH, "critical records come from a large maker")) if rows[most:]]


# ---------------------------------------------------------------- what it says
def _products(doc):
    return sorted({F._name(k) for k, e in F._entries(doc).items() if F._name(k) and F._name(k).lower() != "n/a" and (e.get("defaultStatus") == "affected" or any(v.get("status") == "affected" for v in e.get("versions") or []))})


def _some(names, most=2):
    return F._list(names[:most]) if len(names) <= most else f"{', '.join(names[:most])} and {len(names) - most} more"


def _status(state, record):
    seen = sorted((o["version_at"] or "", o["value"], o["locator"]) for o in state["observations"].values() if o["record"] == record and o["field"] == "vuln_status")
    return seen[-1] if seen else None


def _list_place(feed, digest, text):
    return {"publisher": "CISA's list of vulnerabilities used in attacks", "text": clean(text, 300), "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "sha256": digest}


def _nvd_place(state, record):
    s = _status(state, record)
    m = re.search(r"#sha256=([0-9a-f]{64})", s[2]) if s else None
    if not m or s[1] in {"Analyzed", "Modified"}:
        return []
    return [{"publisher": "NVD", "text": clean(f"Has no analysis of it (status: {s[1]}).", 300), "url": f"https://nvd.nist.gov/vuln/detail/{record}", "sha256": m[1]}]


def _words(sentence):
    """The few words that matter, as they stand in the record."""
    m = SAID.search(sentence) or HEDGED.search(sentence)
    part = sentence[max(0, m.start() - 40):m.end() + 45]
    start = part.find(" ") + 1 if m.start() > 40 else 0
    end = part.rfind(" ") if m.end() + 45 < len(sentence) else len(part)
    return ("…" if start else "") + part[start:end].rstrip(" .") + ("…" if end < len(part) else "")


def _attack(group, state, feed, digest, found):
    """One item for one maker's products, however many records say it. The heaviest record leads."""
    group = sorted(group, key=lambda g: (-((F._rating(g[1][1]) or (0, 0, 0, 0))[3] or 0), g[0]))
    record, newest, (sentence, certain), listed = group[0]
    doc, ids, dated = newest[1], [g[0] for g in group], str((feed or {}).get("dateReleased") or "")[:10]
    published = str(doc["cveMetadata"]["datePublished"])
    author, rating, many = F._author(doc), F._rating(doc), len(ids) > 1
    products = list(dict.fromkeys(x for g in group for x in _products(g[1][1])))
    where = f" in {_some(products)}" if products else ""
    fixed = sorted({v for g in group for e in F._entries(g[1][1]).values() for v in F.ends(e)}, key=F.number)
    names = _some(ids, 4)
    confirmed = [_list_place(feed, digest, f"Holds {names} in the version of {F._day(dated)}.")] if listed and digest else []
    if F._use(doc) == "active":
        confirmed.append(F._place(newest, "CISA's note in the record", f"Marks the exploitation of {record} as active."))
    absent = listed is False and digest and dated
    behind = ([_list_place(feed, digest, f"The version of {F._day(dated)} does not hold {names}.")] if absent else []) + _nvd_place(state, record)
    second = {"at": dated, "text": clean(f"CISA's list of this day {'holds' if listed else 'does not hold'} {names}.", 400), "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "sha256": digest}
    return {"kind": "attacked", "level": "alert" if confirmed else "early", "record": record, "records": ids[:60],
            "title": f"{'Already used in attacks' if certain else 'May already be used in attacks'}: {f'{len(ids)} vulnerabilities' if many else record}{where}." + (f" CISA's list does not have {'them' if many else 'it'}." if absent else ""),
            "happened": f"{F._up(author)} published {names}{', the heaviest' if many else ''} on {F._day(published)}. {'That' if many else 'The'} record says: “{_words(sentence)}”.",
            "impact": F._impact(doc, rating, listed),
            "said": f"{F._up(author)} says so in the {'records' if many else 'record'}." + (f" It is also in {F._list([c['publisher'] for c in confirmed])}." if confirmed else " No second place was found yet, so this stands on one source."),
            "do": (f"The {'records name' if many else 'record names'} {_some(fixed, 4)} as the first {'version' if len(fixed) == 1 else 'versions'} without this problem. Update, and look for signs of misuse from before the update." if fixed else
                   "No fixed version could be read from the record. Check what the maker advises, and look for signs of misuse."),
            "rating": rating[0] if rating else None, "exploited": listed, "confirmed": confirmed, "behind": behind, "who": F._who(doc), **F._known(doc, found, next(iter(_products(doc)), None)),
            "trail": [F._dot("CVE record", "Used in attacks" if certain else "Maybe used"), *([F._dot("CISA's list", "Has it" if listed else "Does not have it", "same" if listed else "differs")] if digest and dated and listed is not None else []),
                      F._dot("Fixed in", _some(fixed, 2)) if fixed else F._dot("Fixed in", "Ask the maker", "unseen")],
            "steps": [F._step(newest, f"{record} says: “{sentence[:330]}”", published), *([second] if digest and dated and listed is not None else [])]}


def _fresh(key, makers, rows, state, feed, digest, found):
    """One item for one maker, however many critical records it published."""
    name, entries = makers[key]
    rows = sorted(rows, key=lambda r: (-(r[2][3] or 0), r[0]))
    record, newest, rating = rows[0]
    products = sorted({x for _, v, _ in rows for x in _products(v[1])})
    ids, fixed = [r[0] for r in rows], sorted({v for _, n, _ in rows for e in F._entries(n[1]).values() for v in F.ends(e)}, key=F.number)
    published = str(newest[1]["cveMetadata"]["datePublished"])
    many = f"{len(ids)} critical vulnerabilities" if ids[1:] else "a critical vulnerability"
    return {"kind": "fresh", "level": "early", "record": record, "records": ids[:60], "title": f"{name} has just published {many} in {_some(products) if products else 'its products'}.",
            "happened": f"{name} published {_some(ids, 4)}{', the heaviest' if ids[1:] else ''} on {F._day(published)}.",
            "impact": f"{F._impact(newest[1], rating, F._exploited(record, state, feed))} CISA's list holds {entries} earlier vulnerabilities of {name} that were used in attacks.",
            "said": f"{name} itself, as the maker. The rating {'of the heaviest ' if ids[1:] else ''}is the one in the record.",
            "do": f"Check whether you use {_some(products, 3) if products else name}." + (f" The {'records name' if ids[1:] else 'record names'} {_some(fixed, 4)} as fixed." if fixed else " Look at the advisory of the maker for the fixed version."),
            "rating": rating[0], "exploited": F._exploited(record, state, feed), "confirmed": [], "behind": _nvd_place(state, record), "who": F._who(newest[1]), **F._known(newest[1], found, next(iter(_products(newest[1])), None)),
            "trail": [F._dot(name, rating[0]), F._dot("CISA's list", f"{entries} from {name} before"), F._dot("Fixed in", _some(fixed, 2)) if fixed else F._dot("Fixed in", "Ask the maker", "unseen")],
            "steps": [F._step(newest, f"{name} published {record}, rated {rating[0]}.", published), {"at": str(feed.get("dateReleased") or "")[:10], "text": clean(f"CISA's list of this day holds {entries} vulnerabilities of {name}.", 400), "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "sha256": digest}]}


def rows(state, captures, feed, digest, projects):
    seen, groups = F._versions(state, captures), {}
    dated = str((feed or {}).get("dateReleased") or "")[:10]
    for record, versions in sorted(seen.items()):
        newest = versions[-1]
        published, sentence = (newest[1].get("cveMetadata") or {}).get("datePublished"), attacked(record, newest[1])
        if not published or not sentence:
            continue
        listed = F._exploited(record, state, feed)
        if listed and (not dated or F.date.fromisoformat(dated) - F.date.fromisoformat(published[:10]) > F.timedelta(days=RECENT)):
            continue              # on the list for a while: everybody can know it
        maker = next((plain(k[0]) for k in F._entries(newest[1])), record)
        groups.setdefault((F._author(newest[1]), maker, listed, sentence[1]), []).append((record, newest, sentence, listed))
    out = [_attack(g, state, feed, digest, projects) for g in groups.values()]
    done, makers, found = {g[0] for rows_ in groups.values() for g in rows_}, large(feed), {}
    for ident in sorted({m[1] for a in state["attempts"].values() if (m := MARK.match(str(a["query"])))}):
        if ident in seen and ident not in done and digest:
            newest = seen[ident][-1]
            rating = F._rating(newest[1])
            key = next((k for e in F._entries(newest[1]) if (k := plain(e[0])) in makers), None)
            if key and rating and F._level(rating) == 0 and (newest[1].get("cveMetadata") or {}).get("datePublished"):
                found.setdefault(key, []).append((ident, newest, rating))
    return out + [_fresh(k, makers, v, state, feed, digest, projects) for k, v in sorted(found.items(), key=lambda x: -makers[x[0]][1])[:GROUPS]]


def any_attack(state, captures):
    return any(attacked(r, v[-1][1]) for r, v in F._versions(state, captures).items())
