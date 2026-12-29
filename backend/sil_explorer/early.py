"""Early news: what somebody has just put down, and the usual lists do not hold.

Two kinds, both decided on captured files:
  attacked  the maker or the record itself says that the vulnerability is used in attacks: in a sentence, in Microsoft's own guide
            ("Exploited: Yes"), in the severity code of the record, where E:A means attacked and E:F or E:H that attack code works, or
            with the mark "known exploited" (`marks.py`).
            CISA's list is read next to it: when it holds the record, that confirms it; when not, the reader knows more than the list;
  fresh     a critical vulnerability has just been published that anybody on the network can use without an account or a click, in a
            product, or of a maker, that stands on CISA's list already. What was attacked before is attacked again more often than the
            rest. How often is measured in `scripts/early_look_back.py`, and the card says it.

Where to look: two exact NVD searches for sentences, one for the critical records of the window, one question to Microsoft, and the
records that stood in the commits that were read anyway. Those only point. `validate.py` builds every row again from the captures.
It says who wrote what and when. It does not say that this app was the first, and it does not check whether an attack took place.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from . import fixes as F, marks
from .conclude import clean

ATTACKED, FRESH, GROUPS, RECENT = 10, 10, 3, 14        # records followed of each kind, makers shown, days
LISTED, SHOWN, NEW, HEARD = 14, 4, 90, 4                # of other lists: records followed, items shown, days since publication; items of which the mentions are counted
RATE = "In a look-back over June to October 2026, 1 in 49 of such records was on that list within two months, half of those within a week."
GUIDE = ("api.msrc.microsoft.com", "/sug/v2.0/en-US/vulnerability")
SAID = re.compile(r"\bexploited in the wild\b|\bexploitation in the wild\b|\bactively (?:being )?exploited\b|\bactive exploitation\b|\bunder active attack\b|\bexploits? (?:\S+ )?exists? in the wild\b"
                  r"|\b(?:aware of|observed|detected)\b[^.]{0,40}\b(?:exploitation|exploit attempts|attempts to exploit)\b|\bexploited (?:as|in) (?:a )?zero[- ]day|\b(?:used|exploited) in (?:limited |targeted )*attacks\b", re.I)
# The careful formula of Apple and Meta. It is repeated as carefully: "may".
HEDGED = re.compile(r"\baware of (?:a report|reports?|information|indications?)\b[^.]{0,80}\b(?:may|might) have been (?:actively )?exploited\b|\b(?:may|might) have been (?:actively )?exploited (?:in the wild|in an? \w+|against)", re.I)
SURE = re.compile(r"\bas exploited in the wild\b", re.I)        # the fixed formula of the CVE Program, whatever else the sentence holds
NOT = re.compile(r"\b(?:no|not|never|unaware|without|nor|neither|isn't|wasn't|hasn't|cannot|if|whether|could be|may be|might be|can be|potentially|likely to be|to prevent|risk of|any)\b(?:\W+\w+){0,8}?\W+(?:exploit|active|attack|use|under)", re.I)
SENTENCE = re.compile(r"(?<=[.!?])\s+|\n+")
MARK = re.compile(r"^Attacked before, critical again: (CVE-\d{4}-\d{4,})$")
LISTS = re.compile(r"^Other lists of attacks: capture ([0-9a-f]{64})$")
NAMED = re.compile(r"^Named in public up to (\d{4}-\d\d-\d\d): (CVE-\d{4}-\d{4,}) capture ([0-9a-f]{64})$")
CIRCL = "vulnerability.circl.lu"
KEV_FILE = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"        # the file that is read; the link for a reader opens the page
# The lists that CIRCL passes on, and what each one rests on. CISA's own list is read at CISA.
KNOWN_LISTS = {"shadowserver": ("Shadowserver", "Saw attempts on its own decoy systems"), "previdian": ("Previdian", "Holds it on the ground of public reports"), "enisa": ("ENISA", "Holds it on the ground of the European CSIRTs"), "circl": ("CIRCL", "Holds it on the ground of its own analysis")}
MICROSOFT = re.compile(r"^Microsoft on attacks: capture ([0-9a-f]{64})$")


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


def marked(doc):
    """"attacked" or "code" when the severity code of the author says so: the E of CVSS, in version 4 or 3."""
    out = set()
    for m in ((doc.get("containers") or {}).get("cna") or {}).get("metrics") or []:
        for version in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
            if isinstance(m, dict) and isinstance(m.get(version), dict):
                sign = re.search(r"/E:([A-Z])", str(m[version].get("vectorString")))
                out.add({"cvssV4_0A": "attacked", "cvssV3_1F": "code", "cvssV3_1H": "code", "cvssV3_0F": "code", "cvssV3_0H": "code"}.get(version + sign[1]) if sign else None)
    return next((x for x in ("attacked", "code") if x in out), None)


def sign(ident, doc, guide=None, others=None):
    """(the words, how sure they are): True, False for "may", "guide" for Microsoft's own list, "attacked" or "code" for the severity code, "mark" for the mark of the publisher, "list" when only others say it."""
    if ident in (guide or {}):
        return "", "guide"
    return attacked(ident, doc) or (("", m) if (m := marked(doc)) else None) or (("", "mark") if marks.marked(doc) else None) or (("", "list") if ident in (others or {}) else None)


def guide(state, captures):
    """({record: Microsoft's entry}, the hash of that answer): what Microsoft itself lists as exploited."""
    doc, digest = F._captured(state, captures, MICROSOFT)
    entries = doc.get("value") if isinstance(doc, dict) else None
    return {str(v["cveNumber"]): v for v in entries or [] if isinstance(v, dict) and F.CVE.fullmatch(str(v.get("cveNumber"))) and v.get("exploited") == "Yes"}, digest


def lists(state, captures):
    """({record: {list: first day}}, the hash of that answer): who else says that a record is used in attacks, as CIRCL in Luxembourg passes it on."""
    doc, digest = F._captured(state, captures, LISTS)
    out = {}
    for v in (doc.get("data") if isinstance(doc, dict) else None) or []:
        try:
            ident, seen = str(v["vulnerability"]["vulnId"]).upper(), str(v["timestamps"].get("first_seen_at") or v["timestamps"]["asserted_at"])[:10]
            names = [str(e.get("source")).lower() for e in v["evidence"]] if v["status"]["exploited"] is True else []
        except (KeyError, TypeError, AttributeError):
            continue
        for name in names:
            if F.CVE.fullmatch(ident) and name in KNOWN_LISTS and re.fullmatch(r"\d{4}-\d\d-\d\d", seen):
                have = out.setdefault(ident, {})
                have[name] = min(have.get(name, seen), seen)
    return out, digest


def heard(state, captures):
    """{record: (how often it was named in public, up to which day)}. Only the number is asked for, never a post or its writer."""
    out = {}
    for a in state["attempts"].values():
        if m := NAMED.match(str(a["query"])):
            doc, _ = F._captured(state, captures, NAMED_ONE(m[2]))
            count = ((doc or {}).get("metadata") or {}).get("count") if isinstance(doc, dict) else None
            if isinstance(count, int) and not isinstance(count, bool) and count >= 0 and not doc.get("data"):
                out[m[2]] = (count, m[1])
    return out


def NAMED_ONE(ident):
    return re.compile(rf"^Named in public up to \d{{4}}-\d\d-\d\d: {ident} capture ([0-9a-f]{{64}})$")


def plain(name):
    """A maker's name without its legal form, to compare one source with another."""
    return re.sub(r"[^a-z0-9]", "", re.sub(r"\b(?:inc|llc|ltd|corp|corporation|company|foundation|software|systems|project|gmbh)\b\.?", "", str(name).lower()))


def makers_on(feed, without=()):
    """{plain name: (name, entries, {plain product: (product, entries)})} of everybody on CISA's list."""
    out = {}
    for v in (feed or {}).get("vulnerabilities") or []:
        if isinstance(v, dict) and v.get("cveID") not in without and (key := plain(v.get("vendorProject") or "")):
            name, n, products = out.get(key, (str(v["vendorProject"]), 0, {}))
            product = plain(v.get("product") or "")
            if len(product) > 3 and product not in {"multipleproducts", key}:
                products[product] = (str(v["product"]), products.get(product, ("", 0))[1] + 1)
            out[key] = (name, n + 1, products)
    return out


def open_door(rating):
    """Critical, over the network, without an account and without a click."""
    v = dict(x.split(":", 1) for x in str(rating[2]).split("/") if ":" in x) if rating else {}
    return bool(rating) and (rating[3] or 0) >= 9 and (v.get("AV"), v.get("PR")) == ("N", "N") and v.get("UI") in {"N", None}


def before(doc, makers):
    """(plain name of a maker on the list, the product of it that was attacked before or None)."""
    found = [(plain(k[0]), plain(k[1])) for k in F._entries(doc)]
    for maker, product in found:
        for known, (name, _) in (makers.get(maker) or ("", 0, {}))[2].items():
            if known in product or (len(product) > 4 and product in known):
                return maker, known
    return next(((m, None) for m, _ in found if m in makers), None)


def choose(rows):
    """rows: (record, version, rating, maker, product). One group per maker: first a product that was attacked before, then who published least at once."""
    groups = {}
    for r in rows:
        groups.setdefault(r[3], []).append(r)
    return sorted(groups.values(), key=lambda g: (not any(r[4] for r in g), len(g), -max(r[2][3] or 0 for r in g), g[0][3]))[:GROUPS]


def _own(sender, makers):
    """The maker behind an address such as psirt@adobe.com, or None."""
    labels = str(sender).rpartition("@")[2].lower().split(".")
    return next((k for k in makers if k in labels), None)


def _names(makers):
    """One pattern for the names of makers and products, as they stand in a text."""
    words = {}
    for key, (name, _, products) in makers.items():
        for word, product in [(name, None), *((p, k) for k, (p, _) in products.items())]:
            if len(word) > 2:
                words.setdefault(word, (key, product))
    return re.compile(r"(?<!\w)(" + "|".join(re.escape(w) for w in sorted(words, key=len, reverse=True)) + r")(?!\w)"), words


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


def _microsoft(p):
    """One question to Microsoft: which of its vulnerabilities of this window does it list as exploited?"""
    if not p.can_act():
        return []
    cap = p.fetcher.get(*GUIDE, [("$filter", f"exploited eq 'Yes' and releaseDate gt {p.window.start:%Y-%m-%d}T00:00:00Z"), ("$top", 50)])
    p.finish(p.reserve(p.source("https://" + "".join(GUIDE), "Microsoft Security Update Guide", "msrc"), f"Microsoft on attacks: capture {cap.sha256}" if cap.status == "observed" else "Microsoft on attacks: not read"),
             "no_result" if cap.status == "observed" else cap.status, [])
    return sorted(guide(p.ledger.read()["state"], p.dir / "captures")[0], reverse=True)


def ask_lists(p):
    """One question to CIRCL: what have other lists of attacks added in this window? It can be slow, so it comes after the first news."""
    if not p.can_act():
        return
    cap = p.fetcher.get(CIRCL, "/api/kev/", [("date_from", f"{p.window.start:%Y-%m-%d}"), ("per_page", 100)])
    p.finish(p.reserve(p.source(f"https://{CIRCL}/api/kev/", "CIRCL Vulnerability-Lookup", "circl"), f"Other lists of attacks: capture {cap.sha256}" if cap.status == "observed" else "Other lists of attacks: not read"),
             "no_result" if cap.status == "observed" else cap.status, [])
    state = p.ledger.read()["state"]
    seen, found = F._versions(state, p.dir / "captures"), lists(state, p.dir / "captures")[0]
    this = p.window.reference.year
    new = sorted((i for i in found if i not in seen and int(i.split("-")[1]) >= this - (p.window.reference.month < 4)), key=lambda i: (len(found[i]), max(found[i].values()), i), reverse=True)
    for cve in new[:LISTED]:
        p.track(cve, "another list says that it is used in attacks")
        p.pending.append({"kind": "lookup", "route": "cve", "target": cve, "priority": 1, "reason": "What is it, and since when is it public?"})
    if new[LISTED:]:
        p.negatives.append({"kind": "discovery_sample_limit", "identifier": "Other lists of attacks", "detail": f"{len(new)} new records stand on other lists; {len(new) - LISTED} were not followed"})


def ask_one(p, cve):
    """Do other lists hold this one record? One question to CIRCL, so that a check of one CVE knows what the news knows."""
    if not p.can_act():
        return
    cap = p.fetcher.get(CIRCL, "/api/kev/", [("vuln_id", cve), ("per_page", 100)])
    p.finish(p.reserve(p.source(f"https://{CIRCL}/api/kev/", "CIRCL Vulnerability-Lookup", "circl"), f"Other lists of attacks: capture {cap.sha256}" if cap.status == "observed" else "Other lists of attacks: not read"),
             "no_result" if cap.status == "observed" else cap.status, [])


def ask_heard(p):
    """How often are the first items named in public? A number for each, from CIRCL. A page that cannot exist is asked for, so no post comes along."""
    state, captures = p.ledger.read()["state"], p.dir / "captures"
    known = {m[2] for a in state["attempts"].values() if (m := NAMED.match(str(a["query"])))}
    for item in [r for r in F.report(state, captures, p.scope["identifiers"]) if r["kind"] in {"attacked", "fresh"}][:HEARD]:
        if item["record"] in known:
            continue
        if not p.can_act():
            return
        cap = p.fetcher.get(CIRCL, "/api/sighting/", [("vuln_id", item["record"]), ("per_page", 1), ("page", 100000)])
        said = f"capture {cap.sha256}" if cap.status == "observed" else "not read"
        p.finish(p.reserve(p.source(f"https://{CIRCL}/api/sighting/", "CIRCL Vulnerability-Lookup", "circl"), f"Named in public up to {p.window.reference:%Y-%m-%d}: {item['record']} {said}"), "no_result" if cap.status == "observed" else cap.status, [])
        if cap.status != "observed":
            return            # a source that does not answer now is not asked four times


def _read_already(p):
    """Records that stood whole in a commit that this run has read."""
    import sil_publications as B
    for cap in list(p.fetcher.cache.values()):
        if cap.status == "observed" and "/cvelistV5/commits/" in cap.url:
            try:
                for file in cap.json().get("files") or []:
                    text = B.rebuilt(file) if re.search(r"xploit|/E:[AFH]", str(file.get("patch"))) else None
                    doc = json.loads(text) if text else {}
                    ident = (doc.get("cveMetadata") or {}).get("cveId")
                    if ident and sign(ident, doc):
                        yield ident
            except (ValueError, KeyError, TypeError, AttributeError):
                continue


def notice(p):
    stamp = lambda t: t.replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")      # noqa: E731
    window = [("pubStartDate", stamp(p.window.start)), ("pubEndDate", stamp(p.window.reference))]
    said = [c for words in ("exploited in the wild", "may have been exploited") for c in
            _search(p, f"records that say they are used in attacks: {words}", [("keywordSearch", words), ("keywordExactMatch", ""), *window, ("resultsPerPage", 100)])]
    said = [c["id"] for c in sorted(said, key=lambda c: str(c.get("published")), reverse=True) if any(SAID.search(t) or HEDGED.search(t) for d in c.get("descriptions") or [] for t in [str(d.get("value"))])]
    said = list(dict.fromkeys([*_microsoft(p), *said, *_read_already(p)]))
    for n, cve in enumerate(said[:ATTACKED]):
        p.track(cve, "its maker or the record says that it is used in attacks")
        p.pending += [{"kind": "lookup", "route": r, "target": cve, "priority": 0, "reason": "What does the record say about attacks, and who follows?"} for r in ("cve", *(("nvd",) if n < F.CHECKED else ()))]
    feed = F.read_list(p) if p.can_act() else None
    try:
        makers = makers_on(feed.json()) if feed is not None and feed.status == "observed" else {}
    except (ValueError, TypeError, AttributeError):
        makers = {}
    found, count = [], {}
    pattern, words = _names(makers) if makers else (None, {})
    for c in _search(p, "critical records of the window that need no login", [("cvssV3Severity", "CRITICAL"), ("cvssV3Metrics", "AV:N/PR:N/UI:N"), *window, ("resultsPerPage", 500)]) if makers else []:
        text = " ".join(str(d.get("value")) for d in c.get("descriptions") or [] if isinstance(d, dict))
        named = [words[w] for w in pattern.findall(text)]
        maker = next((k for k, product in named if product), None) or _own(c.get("sourceIdentifier"), makers) or next((k for k, _ in named), None)
        if maker and c["id"] not in said:
            found.append((not any(product for _, product in named), maker, c["id"]))
            count[maker] = count.get(maker, 0) + 1
    # A name in a text only decides what is read first. Whether it is that maker's product, the record says.
    turns = [ident for _, maker, ident in sorted(found, key=lambda x: (x[0], count[x[1]], x[1], x[2]))]
    source = p.source("https://services.nvd.nist.gov" + F.SEARCH, "NVD CVE API 2.0", "nvd")
    for cve in turns[:FRESH]:
        if not p.can_act():
            break
        p.finish(p.reserve(source, f"Attacked before, critical again: {cve}"), "no_result", [])
        p.track(cve, "critical, without login, and its maker stands on CISA's list")
        p.pending.append({"kind": "lookup", "route": "cve", "target": cve, "priority": 1, "reason": "What does the record say about it?"})
    p.negatives += [{"kind": "discovery_sample_limit", "identifier": name, "detail": f"{len(rows)} {what}; {len(rows) - most} were not followed"}
                    for name, rows, most, what in (("Used in attacks", said, ATTACKED, "records are said to be used in attacks"), ("Critical records of makers on CISA's list", turns, FRESH, "critical records name a maker or product on that list")) if rows[most:]]


# ---------------------------------------------------------------- what it says
def _products(doc):
    return sorted({F.called(k, e) for k, e in F._entries(doc).items() if F._name(k) and F._name(k).lower() != "n/a" and (e.get("defaultStatus") == "affected" or any(v.get("status") == "affected" for v in e.get("versions") or []))})


def _short(names):
    """Product names without their versions, each once."""
    from .what import _plainly
    return list(dict.fromkeys(_plainly(re.sub(r"\s+\d[\w.]*\s+AND\s.*$", "", n)) for n in names))


def _some(names, most=2):
    return F._list(names[:most]) if len(names) <= most else f"{', '.join(names[:most])} and {len(names) - most} more"


def _status(state, record):
    seen = sorted((o["version_at"] or "", o["value"], o["locator"]) for o in state["observations"].values() if o["record"] == record and o["field"] == "vuln_status")
    return seen[-1] if seen else None


def _list_place(feed, digest, text):
    return {"publisher": "CISA's list of vulnerabilities used in attacks", "text": clean(text, 300), "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "sha256": digest, "file": KEV_FILE}


def _unmarked(state, record, captures):
    """NVD's copy of a marked record, when that copy was read and does not show the mark."""
    s = _status(state, record)
    m = re.search(r"#sha256=([0-9a-f]{64})", s[2]) if s else None
    try:
        body = (Path(captures) / f"{m[1]}.bin").read_bytes() if m else b""
    except OSError:
        return []
    return [{"publisher": "NVD", "text": "Does not show the mark, so who only reads NVD can miss it.", "url": f"https://nvd.nist.gov/vuln/detail/{record}", "sha256": m[1]}] if body and not marks.shown_in(body) else []


def _note_place(newest):
    """CISA's own note in the record, when it is older than the news and says nothing about attacks."""
    said, day = F._note(newest[1], "Exploitation")
    return [F._place(newest, "CISA's note in the record", f"Is of {F._day(day)} and mentions no attacks.")] if said in {"none", "poc"} and day else []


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


SAYS = {True: "Already used in attacks", False: "May already be used in attacks", "guide": "Already used in attacks", "attacked": "Marked as attacked", "code": "Attack code that works exists", "mark": "Marked as used in attacks", "list": "Reported as used in attacks"}
DOT = {True: "Used in attacks", False: "Maybe used", "guide": "Used in attacks", "attacked": "Marked as attacked", "code": "Attack code exists", "mark": "Used in attacks", "list": "Used in attacks"}


def _attack(group, state, feed, digest, found, own, others, captures):
    """One item for one maker's products, however many records say it. The heaviest record leads."""
    group = sorted(group, key=lambda g: (-((F._rating(g[1][1]) or (0, 0, 0, 0))[3] or 0), g[0]))
    record, newest, (sentence, certain), listed, at = group[0]
    held = others[0].get(record) or {}
    lists_ = [KNOWN_LISTS[k][0] for k in held]
    doc, ids, dated = newest[1], [g[0] for g in group], str((feed or {}).get("dateReleased") or "")[:10]
    published = str(doc["cveMetadata"]["datePublished"])
    author, rating, many = F._author(doc), F._rating(doc), len(ids) > 1
    products = _short(x for g in group for x in _products(g[1][1]))
    where = f" in {_some(products)}" if products else ""
    # Marks that were set together can be about anything, so there is no version or product that stands for all of them.
    mixed = certain == "mark" and len({next((plain(k[0]) for k in F._entries(g[1][1])), g[0]) for g in group}) > 1
    fixed = [] if mixed else sorted({v for g in group for e in F._entries(g[1][1]).values() for v in F.ends(e)}, key=F.number)
    names = _some(ids, 4)
    own_mark = marks.marked(doc)
    confirmed = [_list_place(feed, digest, f"Holds {names} in the version of {F._day(dated)}.")] if listed and digest else []
    if F._use(doc) == "active":
        confirmed.append(F._place(newest, "CISA's note in the record", f"Marks the exploitation of {record} as active."))
    # Reports that repeat each other are one voice. Who saw attacks on its own systems is a second one.
    sure = bool(confirmed) or ("shadowserver" in held and (certain != "list" or len(held) > 1))
    confirmed += [{"publisher": KNOWN_LISTS[k][0], "text": clean(f"{KNOWN_LISTS[k][1]}, since {F._day(day)}.", 300), "url": f"https://{CIRCL}/vuln/{record}", "sha256": others[1]} for k, day in held.items()]
    absent = listed is False and digest and dated
    first_day = min(held.values()) if certain == "list" else str(at or "")[:10] if certain == "mark" else ""
    older = bool(first_day) and (F.date.fromisoformat(first_day) - F.date.fromisoformat(published[:10])).days > marks.RECENT
    behind = ([_list_place(feed, digest, f"The version of {F._day(dated)} does not hold {names}.")] if absent else []) + (_note_place(newest) if certain in {"mark", "list"} and not many else []) + (_unmarked(state, record, captures) if certain == "mark" else []) + _nvd_place(state, record)
    said = {"list": f"{F._list(lists_ or ['Another list'])} {'say' if lists_[1:] else 'says'} that {'they are' if many else 'it is'} used in attacks. The {'records do' if many else 'record itself does'} not mention it.", "guide": f"Microsoft's own guide lists {'them' if many else 'it'} as exploited.", "attacked": f"The severity code in the {'records' if many else 'record'} says attacked (E:A).",
            "code": f"The severity code in the {'records' if many else 'record'} says that attack code exists and works (E:F or E:H).", "mark": _mark_said(group, author, older, mixed)}.get(certain) or f"{'That' if many else 'The'} record says: “{_words(sentence)}”."
    entry, own_digest = own[0].get(record) or {}, own[1]
    first = ({"at": str(entry.get("releaseDate") or published)[:10], "text": clean(f"Microsoft's guide says about {record}: Exploited, Yes. That means before the update came out.", 400), "url": f"https://msrc.microsoft.com/update-guide/vulnerability/{record}", "sha256": own_digest} if certain == "guide" else
             F._step(newest, f"{record} says: “{sentence[:330]}”" if sentence else f"{record} carries this severity code: {next((str(m[k]['vectorString']) for _, m in F._metrics(doc) for k in ('cvssV4_0', 'cvssV3_1', 'cvssV3_0') if isinstance(m.get(k), dict) and re.search('/E:[AFH]', str(m[k].get('vectorString')))), '')}", published))
    if certain == "list":
        first = {"at": min(held.values()), "text": clean(f"{F._list(lists_)}: {record} is used in attacks. Passed on by CIRCL in Luxembourg.", 400), "url": f"https://{CIRCL}/vuln/{record}", "sha256": others[1]}
    if certain == "mark":
        first = F._step(newest, f"{F._up(author)} {'marked' if at else 'marks'} {record} as known to be exploited.", at or marks.changed(doc) or published)
    second = {"at": dated, "text": clean(f"CISA's list of this day holds {names}.", 400), "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "sha256": digest, "file": KEV_FILE}
    # Who takes the mark of the publisher over repeats it.
    echo = own_mark and marks.FOLLOWS in held
    more = [c["publisher"] for c in confirmed if (certain != "list" or c["publisher"] not in lists_) and not (echo and c["publisher"] == KNOWN_LISTS[marks.FOLLOWS][0])]
    return {"kind": "attacked", "level": "alert" if sure else "early", "record": record, "records": ids[:60],
            "title": f"{'Now ' + SAYS[certain][0].lower() + SAYS[certain][1:] if older else SAYS[certain]}: {f'{len(ids)} vulnerabilities{where}' if many else f'a vulnerability{where}' if where else record}." + (f" CISA's list of {F._day(dated)} does not have {'them' if many else 'it'}." if absent else ""),
            "happened": said if mixed else f"{F._up(author)} published {names}{', the heaviest' if many else ''} on {F._day(published)}. {said}",
            "impact": (f"About {record}, the heaviest: " if mixed else "") + F._impact(doc, rating, listed),
            "said": (f"Microsoft says so in its Security Update Guide." if certain == "guide" else f"{F._list(lists_)} {'say' if lists_[1:] else 'says'} so, not the record." if certain == "list" else f"{F._up(author)} says so, with a mark in the {'records' if many else 'record'}. It does not say how it knows, or when the attacks took place." if certain == "mark" else f"{F._up(author)} says so in the {'records' if many else 'record'}.")
                    + (f" {KNOWN_LISTS[marks.FOLLOWS][0]} lists {'them' if many else 'it'} too, but it usually follows such a mark, so that is no second source." if echo else "") + (f" It is also in {F._list(more)}." if more else "" if sure or echo else " No second place was found yet, so this stands on one source." if others[1] else " Other lists have not been read, so this stands on one source so far."),
            "do": ("Check whether you use one of these. Each record names its own fixed version." if mixed else f"The {'records name' if many else 'record names'} {_some(fixed, 4)} as the first {'version' if len(fixed) == 1 else 'versions'} without this problem. Update, and look for signs of misuse from before the update." if fixed else
                   "No fixed version could be read from the record. Check what the maker advises, and look for signs of misuse."),
            "rating": rating[0] if rating else None, "exploited": listed, "confirmed": confirmed, "behind": behind, "who": F._who(doc), **F._known(doc, found, next(iter(_products(doc)), None), [g[1][1] for g in group]), **({"what": None, "use": None} if mixed else {}),
            "trail": [F._dot("Microsoft" if certain == "guide" else lists_[0] if certain == "list" else F._up(author) if certain == "mark" else "CVE record", DOT[certain]), *([F._dot("CISA's list", "Has it" if listed else "Does not have it", "same" if listed else "differs")] if digest and dated and listed is not None else []),
                      F._dot("Fixed in", _some(fixed, 2)) if fixed else F._dot("Fixed in", "See each record" if mixed else "Ask the maker", "unseen")],
            "steps": [first, *([second] if digest and dated and listed else [])]}


def _mark_said(group, author, older, mixed):
    """What the publisher did, in one or two sentences."""
    record, newest, _, _, at = group[0]
    if len(group) == 1:
        when = f"On {F._day(at)} it marked the record as known to be exploited." if at else f"The record carries its mark “known exploited”. It was last changed on {F._day(marks.changed(newest[1]) or newest[0])}."
        return when + (" The vulnerability is older; the mark is what is new." if at and older else "")
    if not mixed:
        return f"It marked all {len(group)} as known to be exploited." + (" The vulnerabilities are older; the marks are what is new." if older else "")
    docs = [g[1][1] for g in group]
    span = marks.minutes(docs)
    return (f"{F._up(author)} marked {len(group)} records as known to be exploited, within {span} minute{'' if span == 1 else 's'} of each other on {F._day(marks.changed(newest[1]))}: {_some([g[0] for g in group], 4)}."
            " Marks that are set together can be a list that was brought up to date. They do not say when the attacks took place.")


def _fresh(group, makers, state, feed, digest, found):
    """One item for one maker, however many critical records there are."""
    group = sorted(group, key=lambda r: (not r[4], -(r[2][3] or 0), r[0]))
    record, newest, rating, key, known = group[0]
    name, entries, products_ = makers[key]
    ids, many = [r[0] for r in group], len(group) > 1
    products = _short(x for r in group for x in _products(r[1][1]))
    where = _some(products) if products else f"products of {name}"
    fixed = sorted({v for r in group for e in F._entries(r[1][1]).values() for v in F.ends(e)}, key=F.number)
    doc, author, listed = newest[1], F._author(newest[1]), F._exploited(record, state, feed)
    published = str(doc["cveMetadata"]["datePublished"])
    own = what_own(doc)
    past = (f"an earlier one in {products_[known][0]} was" if products_[known][1] == 1 else f"earlier ones in {products_[known][0]} were") if known else (f"an earlier one of {name} was" if entries == 1 else f"earlier ones of {name} were")
    held = f"CISA's list holds {entries} earlier {'vulnerability' if entries == 1 else 'vulnerabilities'} of {name}{f', {products_[known][1]} of them in {products_[known][0]}' if known and entries > 1 else ''}."
    return {"kind": "fresh", "level": "early", "record": record, "records": ids[:60],
            "title": f"{f'{len(ids)} critical vulnerabilities' if many else 'Critical vulnerability'} without login in {where}. {F._up(past)} used in attacks.",
            "happened": f"{F._up(author)} published {_some(ids, 4)}{', the heaviest' if many else ''} on {F._day(published)}. Anybody who can reach it over the network can try: no account and no click are needed.",
            "impact": f"{F._impact(doc, rating, listed)} {held} {RATE}",
            "said": f"{name} itself, as the maker." if own else f"{F._up(author)}, about a product of {name}.",
            "do": f"Check whether you use {_some(products, 3) if products else name}." + (f" The {'records name' if many else 'record names'} {_some(fixed, 4)} as fixed." if fixed else " Look at the advisory of the maker for the fixed version."),
            "rating": rating[0], "exploited": listed, "confirmed": [], "behind": _nvd_place(state, record), "who": F._who(doc), **F._known(doc, found, next(iter(_products(doc)), None), [r[1][1] for r in group]),
            "trail": [F._dot("CISA's list", f"{products_[known][1]} in this product before" if known else f"{entries} from {name} before"), F._dot("New", rating[0], "differs"), F._dot("Fixed in", _some(fixed, 2)) if fixed else F._dot("Fixed in", "Ask the maker", "unseen")],
            "steps": [F._step(newest, f"{F._up(author)} published {record}, rated {rating[0]}.", published), {"at": str(feed.get("dateReleased") or "")[:10], "text": clean(held.replace("CISA's list holds", "CISA's list of this day holds"), 400), "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "sha256": digest}]}


def what_own(doc):
    from . import who
    return who.own_product(F._short(doc), F._vendors(doc))


def fresh(docs, makers):
    """What of these records is `fresh`: (record, version, rating, maker, product attacked before)."""
    for ident, version in docs:
        rating = F._rating(version[1])
        if open_door(rating) and (hit := before(version[1], makers)):
            yield ident, version, rating, *hit


def rows(state, captures, feed, digest, projects, asked=()):
    seen, groups, own, others = F._versions(state, captures), {}, guide(state, captures), lists(state, captures)
    dated = str((feed or {}).get("dateReleased") or "")[:10]
    today = max([dated, *(v[-1][0][:10] for v in seen.values())])          # the newest day that anything in this run is from
    bulk = marks.together([(r, F._author(v[-1][1]), marks.changed(v[-1][1])) for r, v in seen.items() if (sign(r, v[-1][1], own[0]) or ("", ""))[1] == "mark" and marks.is_new(v, others[0].get(r, {}), today)])
    for record, versions in sorted(seen.items()):
        newest = versions[-1]
        published, words = (newest[1].get("cveMetadata") or {}).get("datePublished"), sign(record, newest[1], own[0], others[0])
        held = others[0].get(record) or {}
        known_long = held and (F.date.fromisoformat(min(held.values())) - F.date.fromisoformat(published[:10])).days > NEW if published else True
        if not published or not words or (record not in asked and (words[1] == "list" and known_long or words[1] == "mark" and not marks.is_new(versions, held, today))):
            continue              # an old vulnerability that is attacked again is no news here, and neither is a mark that has stood there for a while
        listed = F._exploited(record, state, feed)
        if listed and (not dated or F.date.fromisoformat(dated) - F.date.fromisoformat(published[:10]) > F.timedelta(days=RECENT)):
            continue              # on the list for a while: everybody can know it
        maker = next((plain(k[0]) for k in F._entries(newest[1])), record)
        since = marks.since(versions) if words[1] == "mark" else None
        if words[1] == "mark" and not since and marks.FOLLOWS in held:
            # The versions before were not read. The list that follows such marks added it on the day of this change, so the mark is of that day.
            since = marks.changed(newest[1]) if marks.changed(newest[1])[:10] == held[marks.FOLLOWS] else None
        groups.setdefault((F._author(newest[1]), bulk.get(record, maker) if words[1] == "mark" else maker, listed, words[1]), []).append((record, newest, words, listed, since))
    # What only a mark or another list says is shown for four makers at most: seen by more than one list first, then the heaviest.
    weight = lambda g: (-max(len(others[0].get(r[0], ())) for r in g), -max((F._rating(r[1][1]) or (0, 0, 0, 0))[3] or 0 for r in g), g[0][0])      # noqa: E731
    only = sorted((k for k in groups if k[3] in {"list", "mark"}), key=lambda k: weight(groups[k]))
    out = [_attack(g, state, feed, digest, projects, own, others, captures) for k, g in groups.items() if k not in only[SHOWN:]]
    done = {g[0] for rows_ in groups.values() for g in rows_}
    picked = sorted({m[1] for a in state["attempts"].values() if (m := MARK.match(str(a["query"])))} - done)
    if not digest or not isinstance(feed, dict):
        return out
    makers = makers_on(feed, picked)          # a record is no reason for itself
    docs = [(i, seen[i][-1]) for i in picked if i in seen and (seen[i][-1][1].get("cveMetadata") or {}).get("datePublished")]
    return out + [_fresh(g, makers, state, feed, digest, projects) for g in choose(fresh(docs, makers))]


def any_attack(state, captures):
    own, others = guide(state, captures)[0], lists(state, captures)[0]
    return any(sign(r, v[-1][1], own, others) for r, v in F._versions(state, captures).items())
