"""News that has not reached everyone: someone did what the record said, and is still affected.

Three kinds here, and two more in early.py, each read from captured CVE records by fixed rules:
  withdrawn    a version that counted as the fix and is counted as affected now;
  incomplete   a later record says in its own words that the fix of an earlier one was not enough, was missed or came back;
  now_affected a product that the record called not affected, and calls affected now.

Where to look comes from sources that name the change, never from a guess:
  - NVD's change log says for which records the author changed the affected versions ("Affected value modified"); the message of each
    commit in the CVE list says which commit holds them. The commits are read so that every author gets a turn;
  - NVD answers one exact search for "incomplete fix" over the window, and in a single check one search for the identifier itself.
Those only point. Every row is decided on the CVE records, and `validate.py` builds the rows again from the captures.

An item is confirmed when a second place says so: a public issue with the record and both versions, NVD's product list, or, for an
incomplete fix, the version lists of both records next to the words of one. It is an alert when it is confirmed and the author or CISA
rates it high or critical, or CISA lists it as used in attacks. No model takes part, and there is no score of our own.
"""
from __future__ import annotations

import json
import re
from datetime import date, timedelta
from pathlib import Path

from . import effects, versions, what, who
from .conclude import clean, en_date, sha256

READS, FOLLOWED, PAIRS, CHECKED, CHECKS, MAX_ROWS = 16, 8, 10, 3, 2, 12      # commits read, records and pairs followed, of those also in NVD and GitHub, issue searches, items
READS_QUICK, LIST_PAGES, LOG_PAGES, LOG_SIZE = 10, 5, 4, 2000
LOOK_BACK_DAYS, READS_BACK, FOLLOWED_BACK = 4, 8, 6      # Nuggets: the days before the news, commits read there, records followed
HISTORY, SEARCH = "/rest/json/cvehistory/2.0", "/rest/json/cves/2.0"
KEV_CHECK = re.compile(r"^Used in attacks: capture ([0-9a-f]{64})$")
UPDATED = re.compile(r"-\s*\d+ updated CVEs?:([^\n]*)")
CVE = re.compile(r"CVE-\d{4}-\d{4,}")
BOUND = re.compile(r'[-+]\s*"(?:lessThan(?:OrEqual)?": "|version": "[^"<]{0,40}<=?\s*)([^"<=\s]{1,60})"')
CALLED = re.compile(r'^-\s*"(?:defaultStatus|status)": "unaffected"', re.M)
CHECK = re.compile(r"^Fix check ([0-9a-f]{12}): capture ([0-9a-f]{64})$")
VERSION = re.compile(r"v?(\d{1,9}(?:\.\d{1,9}){0,4})(?:[-.]?(a|alpha|b|beta|m|rc)[-.]?(\d{1,4})?)?", re.I)
STAGE = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "m": 2, "rc": 3}
FINAL = 4
# GitHub writes a range as one text: ">= 1.0, < 1.5".
RANGE = re.compile(r"(?:(>=|>|=)\s*([^\s,<>=]+))?\s*,?\s*(?:(<=|<)\s*([^\s,<>=]+))?")


def number(value):
    """A version as something that can be compared, or None. Only plain numbers, with alpha, beta, milestone or rc behind them."""
    m = VERSION.fullmatch(str(value))
    if not m:
        return None
    parts = tuple(int(x) for x in m[1].split("."))
    return parts + (0,) * (5 - len(parts)), STAGE[m[2].lower()] if m[2] else FINAL, int(m[3] or 0)


def bounds(v):
    """(first version, first version after the range, last version in the range) as text; None where the entry names none."""
    said, before, last = str(v.get("version")), v.get("lessThan"), v.get("lessThanOrEqual")
    m = RANGE.fullmatch(said.strip()) if re.match(r"\s*[<>=]", said) else None
    if m and not before and not last:
        if m[1] == ">":
            return None                                  # the first affected version is not named
        return (m[2] or "0", m[4] if m[3] == "<" else None, m[4] if m[3] == "<=" else m[2] if m[1] == "=" else None if m[4] else "*")
    open_start = said in {"*", "unspecified"} or (said.lower() == "n/a" and (before or last))      # "n/a" up to 2.3: the start is not known
    return "0" if open_start else said, before, last or (None if before else said)


def spans(entry):
    """The version lines of an entry with every `changes` written out: from its start to the first change, from there to the next, up to the end.
    A change to unaffected behind the end of the range, as Patchstack writes it, is the first fixed version ("fixed"). None when a change cannot be compared."""
    out = []
    for v in entry.get("versions") or []:
        turns = v.get("changes")
        if not turns:
            out.append(v)
            continue
        b = bounds(v)
        low, top = number(b[0]) if b else None, None if not b or "*" in b[1:] else number(b[1] or b[2])
        turns = [(number(t.get("at")), str(t.get("at")), t.get("status")) for t in turns if isinstance(t, dict)] if isinstance(turns, list) else []
        if low is None or (top is None and "*" not in b[1:]) or not turns or any(n is None or s not in {"affected", "unaffected", "unknown"} for n, _, s in turns):
            return None
        turns.sort(key=lambda t: t[0])
        inside = [t for t in turns if t[0] > low and (top is None or (t[0] < top if b[1] else t[0] <= top))]
        fixed = next((at for n, at, s in turns if top is not None and n >= top and s == "unaffected" and (n, at, s) not in inside), None)
        starts = [(b[0], v.get("status")), *((at, s) for _, at, s in inside)]
        for (start, said), after in zip(starts, [*(at for _, at, _ in inside), None]):
            end = {"lessThan": after} if after else {"lessThan": b[1]} if b[1] else {"lessThanOrEqual": b[2]}
            out.append({"version": start, "status": said, **end, **({"fixed": fixed} if fixed and not after and said == "affected" else {})})
    return out


LETTERED = re.compile(r"(\d+(?:\.\d+){1,3})[a-z]{1,3}", re.I)


def beside(at, v):
    """Whether this version surely lies outside a line with a letter behind a bound, such as 1.1.1 up to 1.1.1zk. What the letters mean is
    not read: only a version of another numbered line can be told apart."""
    b = bounds(v)
    parts = [tuple(int(x) for x in m[1].split(".")) if (m := LETTERED.fullmatch(str(x))) else (n[0] if (n := number(x)) else None) for x in ((b[0], b[1] or b[2]) if b else ())]
    if at is None or len(parts) != 2 or None in parts:
        return False
    low, top = parts
    return at[0][:len(low)] < low or at[0][:len(top)] > top


def status(entry, version):
    """(status of this version by the rules of the format, the end of the affected range it is in, whether that end is affected itself).
    None as status when a bound cannot be compared."""
    at, said, end, itself = number(version), entry.get("defaultStatus") or "unknown", None, False
    lines = spans(entry)
    if lines is None:
        return None, None, False
    for v in lines:
        b = bounds(v)
        low = number(b[0]) if b else None
        top = None if not b or "*" in b[1:] else number(b[1] or b[2])
        if at is None or low is None or (top is None and "*" not in b[1:]):
            if beside(at, v):
                continue
            return None, None, False
        if hollow(v) and at < low:
            return None, None, False          # what this line means cannot be read from it, and the text does not say it either
        if low <= at and (top is None or (at < top if b[1] else at <= top)):
            said, end, itself = v.get("status"), v.get("fixed") or (None if top is None else b[1] or b[2]), not b[1] and not v.get("fixed")
    return (said, end, itself) if at is not None else (None, None, False)


def hollow(v):
    """The version where this affected range both starts and ends, or None. By the format such a range holds no version at all: the start
    counts, the end does not. Nearly every Chrome record is written like this, with the real range only in its text (`docs/hollow-ranges.md`)."""
    b = bounds(v) if isinstance(v, dict) and v.get("status") == "affected" and not v.get("changes") else None
    return b[1] if b and b[1] and number(b[1]) and number(b[0]) == number(b[1]) else None


_PLACE = r"(?:Android|iOS|Windows|macOS|Mac|Linux|ChromeOS)"


def _only(said, product, end):
    """" on Android" when the text says that the version is about that system alone. Who takes the version from the text has to take that along."""
    m = re.search(rf"{re.escape(product)}\s+(?:on\s+)+({_PLACE}(?:(?:,\s*|\s+and\s+){_PLACE})*)\s+(?:prior to|before|earlier than)\s+(?:version\s+)?v?{re.escape(end)}", said) if product else None
    return f" on {m[1]}" if m else ""


def called(key, entry):
    """The name of a product line, with the system that it is about when only the text of the record says that."""
    return _name(key) + (entry.get("only") or "")


def affected(doc):
    """The product lines of a record. A range that holds no version is read as "before X" only when the text of the same record says so too;
    `only` then names the system that this text is about."""
    said, out = " ".join(str(t or "") for t in _texts(doc)), []
    for a in ((doc.get("containers") or {}).get("cna") or {}).get("affected") or []:
        if isinstance(a, dict):
            by_text = [x for v in a["versions"] if (x := hollow(v)) and re.search(rf"\b(?:prior to|before|earlier than)\s+(?:version\s+)?v?{re.escape(x)}(?![\w]|\.\d)", said, re.I)] if isinstance(a.get("versions"), list) else []
            out.append({**a, "versions": [{**v, "version": "0"} if hollow(v) in by_text else v for v in a["versions"]], "only": _only(said, str(a.get("product") or ""), by_text[0])} if by_text else a)
    return out


def _entries(doc):
    return {(str(a.get("vendor") or ""), str(a.get("product") or ""), str(a.get("packageName") or "")): a for a in affected(doc)}


def _hollow_place(v):
    """What somebody who only reads the version list does not see."""
    at = next((x for a in ((v[1].get("containers") or {}).get("cna") or {}).get("affected") or [] if isinstance(a, dict) for r in a.get("versions") or [] if (x := hollow(r))), None)
    return [_place(v, "The version list in the record", f"Starts and ends at {at}. Read to the letter it holds no version, so a program that only reads the list finds nothing. The text of the record does name the versions.")] if at and affected(v[1]) != ((v[1].get("containers") or {}).get("cna") or {}).get("affected") else []


def ends(entry):
    """The versions that this entry names as the first one that is no longer affected."""
    out = [end for v in spans(entry) or [] if v.get("status") == "affected" and (b := bounds(v)) and (end := v.get("fixed") or b[1]) and number(end)]
    return sorted(dict.fromkeys(out), key=number)


def _name(key):
    return key[1] or key[2] or key[0]


def same_lines(before, after):
    """[(key before, key now)] for every product line in both versions. A record with one line that got a longer or shorter name for the same
    product, such as OpenSSL and OpenSSL Library, still has the same line."""
    both = sorted(before.keys() & after.keys())
    if not both and len(before) == len(after) == 1:
        (old, new), words = (*before, *after), lambda k: _name(k).lower().split()      # noqa: E731
        short, long = sorted((words(old), words(new)), key=len)
        return [(old, new)] if short and any(long[i:i + len(short)] == short for i in range(len(long))) else []
    return [(k, k) for k in both]


def withdrawn(old, new):
    """[(product, version that ended the affected range before and is affected now, the end of the range now, whether that end is affected itself)]."""
    before, after, out = _entries(old), _entries(new), []
    for was, key in same_lines(before, after):
        for version in ends(before[was]):
            now, end, itself = status(after[key], version)
            if status(before[was], version)[0] in {"unaffected", "unknown"} and now == "affected":
                out.append((_name(key), version, end, itself))
    return sorted(out, key=lambda r: (r[0], number(r[1])))


def now_affected(old, new):
    """Products that the old version calls not affected in so many words, and the new version calls affected."""
    before, after = _entries(old), _entries(new)
    said_no = {k for k, e in before.items() if (e.get("defaultStatus") == "unaffected" and not e.get("versions"))
               or (e.get("versions") and e.get("defaultStatus") != "affected" and all(v.get("status") == "unaffected" for v in e["versions"]))}
    return sorted(_name(k) for was, k in same_lines(before, after) if was in said_no if after[k].get("defaultStatus") == "affected" or any(v.get("status") == "affected" for v in after[k].get("versions") or []))


# ---------------------------------------------------------------- what a record says about the fix of another one
_ID = r"(CVE-\d{4}-\d{4,})"
_FIX = r"(?:fix(?:es)?|patch(?:es)?|mitigations?|remediations?|corrections?|hardening|checks?|sanitizer|validation|protections?|safeguards?|allow-?list|block-?list|deny-?list|filter|guard)"
_LESS = r"(?:incomplete|insufficient|inadequate|partial|ineffective|deficient|not (?:complete|sufficient|enough|effective|exhaustive))"
SAID = (
    ("back", re.compile(rf"\b(?:regression of|reintroduc\w+|re-introduc\w+)\b[^.;]{{0,60}}?{_ID}", re.I)),
    ("not_enough", re.compile(rf"\b{_LESS}(?:ly)?[ -]+(?:\w+ ){{0,2}}?(?:{_FIX}|fixed|patched|mitigated)\b[^.;]{{0,60}}?{_ID}", re.I)),
    ("not_enough", re.compile(rf"\b{_FIX}\b[^.;]{{0,60}}?{_ID}[^;]{{0,90}}?\b(?:(?:is|was|were|are|proved) (?:\w+ )?{_LESS}|(?:did|does|do) not (?:\w+ )?(?:cover|address|fix|resolve|prevent|protect|account|handle|consider|include|apply|extend|go)|missed|only (?:covered|addressed|fixed|restored|applied|handled|protected))\b", re.I)),
    ("not_enough", re.compile(rf"{_ID}(?:'s)? {_FIX} (?:(?:is|was) )?{_LESS}\b", re.I)),
    ("not_enough", re.compile(rf"\bresidual\b[^.;]{{0,40}}?\b(?:of|from|after|for|to|in)\b[^.;]{{0,30}}?{_ID}", re.I)),
    ("not_enough", re.compile(rf"\bbypass(?:es|ing|ed)?\b(?:[^.;]{{0,60}}?\b{_FIX}\b[^.;]{{0,40}}?| (?:of|for) (?:the )?){_ID}", re.I)),
    ("brought", re.compile(rf"\b(?:regression|introduced|caused)\b[^.;]{{0,40}}?\b(?:in|by|from|after)\b[^.;]{{0,20}}?\b(?:the )?(?:fix|patch)\b[^.;]{{0,15}}?{_ID}", re.I)),
)
_NOT = re.compile(r"\b(?:not an? (?:incomplete|regression|bypass)|distinct from|separate from|unrelated to|different (?:\w+ )?(?:from|than)|unlike)\b", re.I)
_SENTENCE = re.compile(r"(?<=[a-z0-9)\]\"”`])[.;!?](?=\s+[A-Z\"(`*\[])|\n\s*\n|\n(?=\s*[-*#])")


def told(ident, *texts):
    """[(form, other record, the sentence)]: what these texts say about the fix of another record. One line per other record."""
    out = {}
    for sentence in (re.sub(r"\s+", " ", x).strip() for text in texts for x in _SENTENCE.split(str(text or "")[:20000])):
        if "CVE-" not in sentence or _NOT.search(sentence):
            continue
        for form, pattern in SAID:
            m = pattern.search(sentence)
            if m and m[1] != ident:
                out.setdefault(m[1], (form, m[1], sentence))
                break
    return list(out.values())


def _texts(doc):
    cna = (doc.get("containers") or {}).get("cna") or {}
    return [cna.get("title"), *(d.get("value") for d in cna.get("descriptions") or [] if isinstance(d, dict) and str(d.get("lang") or "en").lower().startswith("en"))]


# ---------------------------------------------------------------- 1. where to look
def _log(p, start, until, quick=False):
    """{record: author} for the records whose affected versions their author changed in the window, from NVD's change log. None when it did not answer."""
    out, source = {}, p.source("https://services.nvd.nist.gov" + HISTORY, "NVD CVE Change History API", "nvd")
    at, total = 0, 0
    for page in range(2 if quick else LOG_PAGES):
        if not p.can_act():
            break
        cap = p.fetcher.get("services.nvd.nist.gov", HISTORY, [("changeStartDate", start), ("changeEndDate", until), ("eventName", "CVE Modified"), ("resultsPerPage", LOG_SIZE), ("startIndex", at)])
        p.finish(p.reserve(source, f"affected versions changed, part {page + 1}"), "no_result" if cap.status == "observed" else cap.status, [])
        try:
            doc = cap.json() if cap.status == "observed" else {}
            for row in doc.get("cveChanges") or []:
                c = row["change"]
                if CVE.fullmatch(str(c.get("cveId"))) and any(d.get("type") == "Affected" and "modified" in str(d.get("newValue")).lower() for d in c.get("details") or []):
                    out[c["cveId"]] = str(c.get("sourceIdentifier"))
        except (ValueError, KeyError, TypeError, AttributeError):
            return out or None
        if cap.status != "observed":
            return out or None
        total = doc.get("totalResults") or 0
        # NVD lists the oldest change first. Who is in a hurry reads the first part and the newest one.
        at = max(LOG_SIZE, total - LOG_SIZE) if quick else at + LOG_SIZE
        if at >= total:
            break
    return out


def order(commits, changed, limit):
    """Which commits to read: each author of a change gets a turn, and a commit of more than a hundred files costs a request per hundred.
    `commits` is {sha: every record it names}, `changed` is {record: author}."""
    left = {sha: {i for i in ids if i in changed} for sha, ids in commits.items()}
    left, turns, seen, out, spent = {k: v for k, v in left.items() if v}, {}, set(), [], 0
    cost = lambda sha: -(-len(commits[sha]) // 100)      # noqa: E731
    while left:
        def worth(sha):
            per = {}
            for i in left[sha] - seen:
                per[changed[i]] = per.get(changed[i], 0) + 1
            return sum(min(n, 3) / (1 + turns.get(a, 0)) for a, n in per.items()) / cost(sha), -len(commits[sha]), sha
        sha = max(left, key=worth)
        new = left.pop(sha) - seen
        if not new or spent + cost(sha) > limit:
            continue
        spent, seen = spent + cost(sha), seen | new
        out.append(sha)
        for i in new:
            turns[changed[i]] = turns.get(changed[i], 0) + 1
    return out


def candidates(doc):
    """{record: rank} for one captured commit. Rank 0: the end of a range moved up, so what counted as fixed may not be. Rank 1: "unaffected"
    became "affected". Rank 2: an end of a range went away. A hint about where to look, never a finding."""
    out = {}
    for f in doc.get("files") or []:
        m = re.fullmatch(r"cves/\d{4}/\d+xxx/(CVE-\d{4}-\d{4,})\.json", str(f.get("filename")))
        if not m or f.get("status") != "modified":
            continue
        gone, come, up = [], [], False
        for line in [*(f.get("patch") or "").split("\n"), " "]:
            end = BOUND.match(line)
            if line[:1] == "-" and not come:
                gone += [end[1]] if end else []
            elif line[:1] == "+":
                come += [end[1]] if end else []
            elif gone or come:           # one place in the file ends here: what was taken away against what came for it
                old, new = [number(x) for x in gone if number(x)], [number(x) for x in come if number(x)]
                up = up or any(o < n and n[0][0] == o[0][0] for o in old if o not in new for n in new)
                out.setdefault(m[1], 2) if any(o not in new for o in old) else None
                gone, come = [], []
        if CALLED.search(f.get("patch") or "") and re.search(r'^\+\s*"(?:defaultStatus|status)": "affected"', f["patch"], re.M):
            out[m[1]] = 1
        if up:
            out[m[1]] = 0
    return out


def follow(p, new, old, why):
    for ident in (new, old):
        p.track(ident, why)
        p.pending.append({"kind": "lookup", "route": "cve", "target": ident, "priority": 0, "reason": "What do both records say about the versions?"})


def named_by_later(p, words, params=()):
    """One exact NVD search. Returns [(later record, earlier record)] for the descriptions that speak about the fix of another record."""
    if not p.can_act():
        return []
    cap = p.fetcher.get("services.nvd.nist.gov", SEARCH, [("keywordSearch", words), ("keywordExactMatch", ""), *params, ("resultsPerPage", 100)])
    source = p.source("https://services.nvd.nist.gov" + SEARCH, "NVD CVE API 2.0", "nvd")
    p.finish(p.reserve(source, f"later records about a fix: {words}"), "no_result" if cap.status == "observed" else cap.status, [])
    out = []
    try:
        for row in cap.json().get("vulnerabilities") or [] if cap.status == "observed" else []:
            c = row["cve"]
            out += [(c["id"], other) for _, other, _ in told(c["id"], *(d.get("value") for d in c.get("descriptions") or [] if d.get("lang") == "en")) if CVE.fullmatch(str(c.get("id")))]
    except (ValueError, KeyError, TypeError, AttributeError):
        pass
    return out


def ask_one(p, cve):
    """Was the fix of this record enough? Does it say that the fix of an earlier one was not? Asked in a check of one record."""
    pairs = [(new, old) for new, old in named_by_later(p, cve) if cve in {new, old}]
    # NVD lists the oldest first; the newest successor matters most.
    for new, old in list(reversed(pairs))[:CHECKED]:
        follow(p, new, old, "a later record speaks about the fix")


def ask_own(p):
    """A record that was read and names an earlier one: that earlier record is needed too, to compare."""
    seen = _versions(p.ledger.read()["state"], p.dir / "captures")
    for ident in list(p.scope["identifiers"]):
        for _, other, _ in told(ident, *_texts(seen[ident][-1][1]))[:CHECKED] if ident in seen else []:
            if other not in seen:
                p.track(other, "its fix is named by a later record")
                p.execute({"kind": "lookup", "route": "cve", "target": other, "priority": 0, "reason": "What did the earlier record name as the fix?"})


def _corrected(p, start, until, quick, reads):
    """The records whose affected versions their author corrected in this time: the likely ones first, one of each author before the second.
    Returns (ranked records, {record: author} of NVD's change log or None, records in the commits that were read, whether the list was cut off)."""
    import sil_publications as B
    try:
        caps, _, cut = B.listing(p.fetcher, start.isoformat(), until.isoformat(), LIST_PAGES)      # the first pages were asked before in this run
        named = {c["sha"]: set(CVE.findall((c.get("commit") or {}).get("message") or "")) for cap in caps if cap.status == "observed" for c in cap.json()}
        updated = {i for cap in caps if cap.status == "observed" for c in cap.json() for m in UPDATED.findall((c.get("commit") or {}).get("message") or "") for i in CVE.findall(m)}
    except (ValueError, KeyError, TypeError, AttributeError):
        return None
    changed = _log(p, stamp(start), stamp(until), quick)
    source, hints = p.source("https://github.com/CVEProject/cvelistV5/commits", "CVE Program record (CVEProject/cvelistV5 git)", "cve-program"), {}
    chosen = order(named, changed if changed is not None else dict.fromkeys(updated, "unknown"), reads)
    for sha in chosen:
        for page in range(1, -(-len(named[sha]) // 100) + 1):
            if not p.can_act():
                break
            cap = p.fetcher.get("api.github.com", f"/repos/{B.REPO}/commits/{sha}", [("per_page", B.FILES), *([("page", page)] if page > 1 else [])])
            p.finish(p.reserve(source, f"changed records:{sha}:{page}"), "no_result" if cap.status == "observed" else cap.status, [])
            try:
                hints.update(candidates(cap.json()) if cap.status == "observed" else {})
            except (ValueError, AttributeError, TypeError):
                continue
    turns, ranked = {}, []
    for cve, rank in sorted(hints.items(), key=lambda h: h[1]):              # one of each author first, so that a mass correction does not fill the list
        author = (changed or {}).get(cve, "unknown")
        turns[author] = turns.get(author, 0) + 1
        ranked.append((rank == 2, turns[author], cve))
    return [cve for *_, cve in sorted(ranked, key=lambda r: r[:2])], changed, set().union(*(named[s] for s in chosen)), cut


def _follow_corrected(p, records, checked):
    for n, cve in enumerate(records):
        p.track(cve, "the affected versions were corrected")
        why = "Does the version that was named as the fix still count as one?"
        p.pending += [{"kind": "lookup", "route": r, "target": cve, "priority": 0, "reason": why} for r in ("cve-history", "cve", *(("nvd",) if n < checked else ()))]
        if n < checked:
            p.pending.append({"kind": "ghsa-for-cve", "target": cve, "priority": 1, "reason": "Does this source still name the old version?"})


def stamp(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def look_back(p):
    """Nuggets: corrections of the days before the news. A copy gets three days before it counts as behind, so in the news itself nobody can be.
    NVD is asked about the few that matter most: a version that counted as repaired comes before every other change. Returns those records."""
    until = p.window.start.replace(microsecond=0)
    if not p.can_act() or not (found := _corrected(p, until - timedelta(days=LOOK_BACK_DAYS), until, True, READS_BACK)):
        return []
    followed = found[0][:FOLLOWED_BACK]
    _follow_corrected(p, followed, 0)
    tasks, p.pending = p.pending, []
    p.run_tasks(tasks)
    if found[0][FOLLOWED_BACK:]:
        p.negatives.append({"kind": "discovery_sample_limit", "identifier": "Corrections of the days before", "detail": f"{len(found[0])} records changed the end of an affected range; {len(found[0]) - FOLLOWED_BACK} were not followed"})
    heavy = {r["record"] for r in rows(p.ledger.read()["state"], p.dir / "captures")}
    return sorted(followed, key=lambda c: c not in heavy)


def notice(p, quick=False):
    """Discovery: read the commits that hold a change of affected versions, and ask NVD for records about an incomplete fix."""
    start, until = p.window.start.replace(microsecond=0), p.window.reference.replace(microsecond=0)
    if not (found := _corrected(p, start, until, quick, READS_QUICK if quick else READS)):
        return
    ranked, changed, read, cut = found
    _follow_corrected(p, ranked[:FOLLOWED], CHECKED)
    pairs = named_by_later(p, "incomplete fix", [("pubStartDate", stamp(start)), ("pubEndDate", stamp(until))])
    pairs = list(dict.fromkeys(reversed(pairs)))
    for new, old in pairs[:PAIRS]:
        follow(p, new, old, "a new record says that an earlier fix was not enough")
    limits = [("Changes of affected versions", f"NVD's change log did not answer, so the commits with most changes were read" if changed is None else
               f"{len(changed)} records had their affected versions changed; {len(read & changed.keys())} of them stood in the commits that were read" + ("; the list of commits was cut off" if cut else ""))]
    if ranked[FOLLOWED:]:
        limits.append(("Corrected versions", f"{len(ranked)} records changed the end of an affected range; {len(ranked) - FOLLOWED} were not followed"))
    if pairs[PAIRS:]:
        limits.append(("Incomplete fixes", f"{len(pairs)} records speak about an incomplete fix; {len(pairs) - PAIRS} were not followed"))
    p.negatives += [{"kind": "discovery_sample_limit", "identifier": name, "detail": detail} for name, detail in limits]


# ---------------------------------------------------------------- 2. read
def _versions(state, captures):
    """{record: [(date, document, capture hash, address)]} for every captured version of a CVE record, oldest first."""
    out = {}
    for o in state["observations"].values():
        address, _, rest = o["locator"].partition("#sha256=")
        if o["field"] != "state" or not o["record"].startswith("CVE-") or not ("cvelistV5" in address or "cveawg.mitre.org" in address or "www.cve.org" in address):
            continue
        digest = rest[:64]
        try:
            raw = (Path(captures) / f"{digest}.bin").read_bytes()
            doc = json.loads(raw)
        except (OSError, ValueError):
            continue
        if sha256(raw) == digest and (doc.get("cveMetadata") or {}).get("cveId") == o["record"]:
            out.setdefault(o["record"], {})[o["version_at"]] = (o["version_at"], doc, digest, address)
    return {k: [v[t] for t in sorted(v)] for k, v in out.items()}


PUBLISHERS = {"GitHub_M": "GitHub", "redhat": "Red Hat", "apache": "Apache", "microsoft": "Microsoft", "siemens": "Siemens", "hackerone": "HackerOne", "PSF": "the Python Software Foundation", "rapid7": "Rapid7", "openssl": "OpenSSL", "mitre": "MITRE", "openjs": "the OpenJS Foundation", "adobe": "Adobe", "oracle": "Oracle", "cisco": "Cisco", "apple": "Apple", "fortinet": "Fortinet", "ibm": "IBM", "jpcert": "JPCERT/CC", "mozilla": "Mozilla", "mongodb": "MongoDB"}


def _author(doc):
    """Who published the record, by the short name that the CVE Program gives, or the name that people know."""
    name = str((doc.get("cveMetadata") or {}).get("assignerShortName") or "the CVE Program")
    return PUBLISHERS.get(name, name)


def _up(text):
    return text[:1].upper() + text[1:]


def _day(at):
    return en_date(at[:10])


def _metrics(doc):
    """[(who, one metric)], the author of the record first and then the additions of others, such as CISA."""
    c = doc.get("containers") or {}
    parts = [(_author(doc), c.get("cna") or {})] + [(str(((a.get("providerMetadata") or {}).get("shortName")) or "another party").removesuffix("-ADP"), a) for a in c.get("adp") or [] if isinstance(a, dict)]
    return [(who, m) for who, part in parts for m in part.get("metrics") or [] if isinstance(m, dict)]


def _rating(doc):
    """(rating in words, who gave it, the CVSS vector, the score), or None."""
    for who, m in _metrics(doc):
        for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
            v = m.get(k)
            if isinstance(v, dict) and v.get("baseSeverity"):
                return f"{str(v['baseSeverity']).capitalize()}{f' ({v['baseScore']})' if v.get('baseScore') is not None else ''}", who, str(v.get("vectorString") or ""), v.get("baseScore") if isinstance(v.get("baseScore"), (int, float)) else None
    return None


def _note(doc, key):
    """(what CISA noted under this name when it sorted the record, the day of that note). SSVC is a note in the record and something else than CISA's list of attacks."""
    for by, m in _metrics(doc):
        other = m.get("other") if isinstance(m.get("other"), dict) else {}
        if by == "CISA" and other.get("type") == "ssvc":
            content = other.get("content") or {}
            day = str(content.get("timestamp") or "")[:10]
            for o in content.get("options") or []:
                if isinstance(o, dict) and o.get(key):
                    return str(o[key]).lower(), day if re.fullmatch(r"\d{4}-\d\d-\d\d", day) else ""
    return None, ""


def _use(doc):
    """What CISA noted about use in attacks: "active", "poc" or None."""
    said = _note(doc, "Exploitation")[0]
    return said if said in {"active", "poc"} else None


def _automatic(doc):
    """What CISA noted about attacking many systems by program (SSVC, "Automatable"): "yes", "no" or None. Only its own words count, no guess from a rating."""
    said = _note(doc, "Automatable")[0]
    return said if said in {"yes", "no"} else None


def _noted(doc):
    """How a sentence about CISA's note begins, with its day: a note is not renewed when something happens later."""
    day = _note(doc, "Exploitation")[1] or _note(doc, "Automatable")[1]
    return f"CISA noted on {_day(day)}" if day else "CISA notes"


def rows(state, captures):
    """One row per record whose correction still stands in the newest version that was read."""
    out = []
    for record, versions in sorted(_versions(state, captures).items()):
        newest, gone, flipped = versions[-1], {}, {}
        entries = _entries(newest[1])
        for a, b in zip(versions, versions[1:]):
            for product, version, _, _ in withdrawn(a[1], b[1]):
                # What was put right again later is no news. The newest version decides, also about the new end of the range.
                now = next((x for k, e in entries.items() if _name(k) == product and (x := status(e, version))[0] == "affected"), None)
                if now:
                    gone.setdefault(product, []).append((version, now[1], now[2], a, b))
            for product in now_affected(a[1], b[1]):
                if product not in now_affected(b[1], newest[1]) and any(_name(k) == product and (e.get("defaultStatus") == "affected" or any(v.get("status") == "affected" for v in e.get("versions") or [])) for k, e in entries.items()):
                    flipped[product] = (a, b)
        row = {"record": record, "doc": newest[1], "newest": newest, "author": _author(newest[1])}
        if gone:
            product, hits = next(iter(gone.items()))
            old = list(dict.fromkeys(h[0] for h in hits))
            only = next((e.get("only") or "" for k, e in entries.items() if _name(k) == product), "")
            out.append({**row, "kind": "withdrawn", "product": product, "only": only, "more": len(gone) - 1, "old": old, "new": hits[-1][1], "itself": hits[-1][2], "was": hits[-1][3], "now": hits[-1][4], "each": {h[0]: h[1] for h in hits if h[1] and not h[2]},
                        "key": sha256("|".join([record, product, *old]).encode())[:12]})
        elif flipped:
            product = next(iter(flipped))
            out.append({**row, "kind": "now_affected", "product": product, "more": len(flipped) - 1, "was": flipped[product][0], "now": flipped[product][1], "key": sha256(f"{record}|{product}|now".encode())[:12]})
    return out


def together(found):
    """Records of one product that were corrected to the same version at nearly the same time are one piece of news: two cards with the same title would say
    nothing more. The one that gave the newest version as fixed leads. "Nearly the same time" is what Discovery takes for changes in bulk."""
    from datetime import datetime
    from .inquiry import CLUSTER_SPAN
    by, out = {}, []
    for r in found:
        by.setdefault((r["kind"], r["author"], r["product"], r.get("only"), r.get("new"), r.get("itself")) if r["kind"] == "withdrawn" and r["new"] else r["key"], []).append(r)
    for group in by.values():
        at = sorted(datetime.fromisoformat(r["now"][0]) for r in group)
        if len(group) < 2 or at[-1] - at[0] > CLUSTER_SPAN:
            out += group
            continue
        newest = max((v for r in group for v in r["old"]), key=number)
        group.sort(key=lambda r: (newest not in r["old"], -((_rating(r["doc"]) or (0, 0, 0, 0))[3] or 0), _level(_rating(r["doc"])), r["record"]))
        old = sorted({v for r in group for v in r["old"]}, key=number)
        out.append({**group[0], "old": old, "group": [r["record"] for r in group], "docs": [r["doc"] for r in group], "key": sha256("|".join([group[0]["product"], *sorted(r["key"] for r in group)]).encode())[:12]})
    return out


def _same(a, b):
    plain = lambda k: {re.sub(r"[^a-z0-9]", "", x.lower()) for x in k[1:] if x} - {"", "na", "unspecified"}      # noqa: E731
    return bool(plain(a) & plain(b))


def _alone(names):
    return names.pop() if len(names) == 1 else ""


def pairs(state, captures):
    """One row per earlier record whose fix a later record calls not enough, with the versions that both records name."""
    seen, out = _versions(state, captures), {}
    for record, versions in sorted(seen.items()):
        newest = versions[-1]
        for form, other, sentence in told(record, *_texts(newest[1])):
            if other not in seen:
                continue
            before = seen[other][-1]
            first, later = ((d[1].get("cveMetadata") or {}).get("datePublished") or "" for d in (before, newest))
            if not first or not later or first >= later:
                continue
            proof = [(_name(k), v, end, itself) for a, e in _entries(before[1]).items() for k, n in _entries(newest[1]).items() if _same(a, k)
                     for v in ends(e) for now, end, itself in [status(n, v)] if now == "affected"]
            row = {"kind": "incomplete", "form": form, "record": record, "other": other, "doc": newest[1], "newest": newest, "before": before, "author": _author(newest[1]), "sentence": sentence,
                   "proof": list(dict.fromkeys(proof)), "product": _alone({_name(k) for k in _entries(newest[1])}), "silent": record not in json.dumps(before[1]), "dates": (first, later), "key": sha256(f"{record}|{other}".encode())[:12]}
            out.setdefault((other, row["author"]), []).append(row)
    return [max(rows_, key=lambda r: (bool(r["proof"]), -_level(_rating(r["doc"])), r["dates"][1])) | {"also": sorted(r["record"] for r in rows_)} for rows_ in out.values()]


# ---------------------------------------------------------------- 3. confirm
def query(row):
    return f'"{row["record"]}" "{row["old"][0]}"' + (f' "{row["new"]}"' if row["new"] else "")


def collect(p):
    """Does a second place name the record together with both versions? One exact search each; the answer is kept. And CISA's list, once."""
    state, captures = p.ledger.read()["state"], p.dir / "captures"
    found, linked = rows(state, captures), pairs(state, captures)
    for row in [r for r in found if r["kind"] == "withdrawn"][:CHECKS]:
        if not p.can_act(searches=True):
            break
        cap = p.fetcher.get("api.github.com", "/search/issues", [("q", query(row)), ("per_page", 5)])
        source = p.source("https://api.github.com/search/issues", "GitHub issue search", "github-search")
        said = f"capture {cap.sha256}" if cap.status == "observed" else f"search failed, {cap.status}"
        p.finish(p.reserve(source, f"Fix check {row['key']}: {said}"), "no_result", [])
    listing(p, bool(found or linked))


def listing(p, needed=False):
    """CISA's list, once, when something was found that it can say something about. The answer is bound to the journal."""
    from . import early
    state, captures = p.ledger.read()["state"], p.dir / "captures"
    if any(KEV_CHECK.match(str(a["query"])) for a in state["attempts"].values()) or not p.can_act():
        return
    if needed or early.any_attack(state, captures) or any(early.MARK.match(str(a["query"])) for a in state["attempts"].values()) or rows(state, captures) or pairs(state, captures):
        read_list(p)


def read_list(p):
    """CISA's list, bound to the journal as soon as it is read. At the end of a long Discovery there was once no time left for it, and every
    card then left out that CISA does not have the record, although the file had been fetched in the first minute."""
    import sil_sources as S
    cap = p.fetcher.get(*S.KEV_FEED, [])
    p.finish(p.reserve(p.source("https://" + "".join(S.KEV_FEED), "CISA KEV feed (cisa.gov)", "cisa-kev"), f"Used in attacks: capture {cap.sha256}" if cap.status == "observed" else "Used in attacks: list not read"),
             "no_result" if cap.status == "observed" else cap.status, [])
    return cap


def mentions(record, counted):
    """How well known it is already, as a number that somebody else counts."""
    if record not in counted:
        return None
    n, day = counted[record]
    times = "Not named" if n == 0 else "Named once" if n == 1 else f"Named {n:,} times"
    return clean(f"{times} in public posts and pages up to {_day(day)}, by the count of CIRCL in Luxembourg. For comparison, the Exchange vulnerability of 7 December 2026 (CVE-2026-145693): 429 times.", 400)


def explain(p):
    """Ask GitHub what the projects in the news are, for the records that no open list explains better."""
    state, captures = p.ledger.read()["state"], p.dir / "captures"
    seen = _versions(state, captures)
    what.look(p, [seen[r["record"]][-1][1] for r in report(state, captures, p.scope["identifiers"]) if r["record"] in seen])


def _named(text, version):
    return re.search(rf"(?<![\w.]){re.escape(version)}(?![\w]|\.\d)", text) is not None


def _captured(state, captures, pattern, key=None):
    """The captured answer that an attempt of this run points at."""
    for a in state["attempts"].values():
        m = pattern.match(str(a["query"]))
        if m and (key is None or m[1] == key):
            digest = m[m.lastindex]
            try:
                raw = (Path(captures) / f"{digest}.bin").read_bytes()
                return (json.loads(raw), digest) if sha256(raw) == digest else (None, None)
            except (OSError, ValueError):
                return None, None
    return None, None


def _others(row, state, captures):
    """Public issues that name the record, the old version and the new one, from the captured answer. A person reads them; this only finds them."""
    doc, digest = _captured(state, captures, CHECK, row["key"])
    out = []
    for it in (doc.get("items") or []) if isinstance(doc, dict) else []:
        text = f"{it.get('title') or ''}\n{it.get('body') or ''}"
        if row["record"] in text and row["new"] and any(_named(text, v) for v in row["old"]) and _named(text, row["new"]) and str(it.get("html_url") or "").startswith("https://github.com/"):
            out.append({"publisher": "/".join(it["html_url"].split("/")[3:5]), "text": clean(f"Names the record with both versions: “{it.get('title') or ''}”", 300), "url": it["html_url"], "sha256": digest})
    return out[:3]


# ---------------------------------------------------------------- 4. compare
def _nvd(row, state, captures):
    """What the product list of NVD says about the old version: (still the end of a range, counted as vulnerable)."""
    from .chain import _copies, _covers, _digest
    from .public import expand
    seen = _copies(state, "nvd-api", row["record"], "cpe_ranges")
    if not seen:
        return None
    o = seen[-1][1]
    try:
        ranges = [r for r in json.loads(expand(o["value"], _digest(o), "nvd-api", row["record"], "cpe_ranges", captures)) if r[5]]
    except (ValueError, TypeError, IndexError):
        return None
    still = [v for v in row["old"] if any(r[4] == v for r in ranges)]
    covered = [v for v in row["old"] if ranges and number(v) and number(v)[1] == FINAL and _covers(ranges, v)]
    place = {"publisher": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{row['record']}", "sha256": _digest(o)}
    return ("behind", {**place, "text": f"Still gives {_list(still)} as the first version that is not affected."}) if still else ("confirmed", {**place, "text": f"Also counts {_list(covered)} as vulnerable."}) if covered else None


LEVELS = ("Critical", "High", "Medium", "Low", "None")


def _level(rating):
    word = rating[0].split(" ")[0] if rating else ""
    return LEVELS.index(word) if word in LEVELS else len(LEVELS)


def _exploited(record, state, feed):
    """Whether CISA lists it as used in attacks: true, false, or None when its list was not read."""
    if isinstance(feed, dict) and isinstance(feed.get("vulnerabilities"), list):
        return any(isinstance(v, dict) and v.get("cveID") == record for v in feed["vulnerabilities"])
    said = sorted((o["version_at"], o["value"]) for o in state["observations"].values() if o["record"] == record and o["field"] == "listed")
    return said[-1][1] == "true" if said else None


def _list(items):
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def _impact(doc, rating, listed, other=None, other_listed=None, marked=False):
    """How much it matters, only in the words of others: the rating, and what CISA knows about attacks. What somebody can do with it stands in `effects.py`."""
    out = [f"Rated {rating[0][0].lower()}{rating[0][1:]} by {rating[1]}." if rating else f"{_up(_author(doc))} gives no rating in figures."]
    use = _use(doc)
    if listed:
        out.append("CISA lists it as used in attacks.")
    elif use:
        out.append(f"{_noted(doc)} that it is used in attacks." if use == "active" else f"{_noted(doc)} that a public proof of concept exists.")
    if auto := _automatic(doc):
        by = "The same note says" if use and not listed else _noted(doc)
        out.append(f"{by} that attackers {'can automate' if auto == 'yes' else 'cannot reliably automate'} the attack.")
    if marked:
        out.append(f"{_up(_author(doc))} marks it as used in attacks.")
    if other_listed:
        out.append(f"CISA lists the earlier one, {other}, as used in attacks.")
    return " ".join(out)


def _short(doc):
    return str((doc.get("cveMetadata") or {}).get("assignerShortName") or "")


def _vendors(doc):
    return list(dict.fromkeys(k[0] for k in _entries(doc) if k[0]))


def _refers(doc):
    """Where the record points to, by site. For a publisher that is not the maker, that is where the news comes from."""
    cna = (doc.get("containers") or {}).get("cna") or {}
    hosts = list(dict.fromkeys(m[1].removeprefix("www.") for r in cna.get("references") or [] if isinstance(r, dict) and (m := re.match(r"https?://([^/\s:]+)", str(r.get("url"))))))
    return f" The record refers to {_list(hosts[:3])}{' and others' if hosts[3:] else ''}." if hosts and who.own_product(_short(doc), _vendors(doc)) is False else ""


def _who(doc):
    return clean(who.about(_short(doc), _up(_author(doc)), _vendors(doc)) + _refers(doc), 700)


def _known(doc, found, product=None, docs=()):
    """What the product is, and where that and the facts about the publisher come from."""
    said = what.describe(doc, found, product)
    return {"what": said["text"] if said else None, "about": [{**s, "of": "what"} for s in (said or {}).get("sources") or []] + [{"publisher": a, "url": u, "of": "who"} for a, u in who.sources(_short(doc), _vendors(doc))],
            "effect": effects.of(str((doc.get("cveMetadata") or {}).get("cveId") or ""), doc, docs), "names": what.names([doc, *docs]), "use": what.use(doc, product), "affected": versions.listed([doc, *docs])}


def _dot(name, value, state="same"):
    """One record in the drawing: "same", "differs" (red) or "unseen" (an open one)."""
    return {"name": clean(name, 40), "value": clean(value, 40), "state": state}


def _place(v, publisher, text):
    return {"publisher": clean(publisher, 160), "text": clean(text, 300), "url": v[3], "sha256": v[2]}


def _step(v, text, at=None):
    return {"at": at or v[0], "text": clean(text, 400), "url": v[3], "sha256": v[2]}


def _until(end, itself):
    return "" if not end else f", up to and including {end}" if itself else f", up to {end}"


def _advice(end, itself, other=False):
    record = "The later record" if other else "The record"
    if end and not itself:
        return f"{record} names {end} as the first version without this problem. Check which version you run."
    return f"{record} names no fixed version{f'; {end} is affected too' if end else ''}. Check what the maker advises before you rely on an update."


def _withdrawn(row, state, captures):
    others, nvd = _others(row, state, captures), _nvd(row, state, captures)
    old, many = _list(row["old"]), len(row["old"]) > 1
    final = [v for v in row["old"] if number(v)[1] == FINAL] or row["old"]          # few people run a preview, so the title names the releases
    more = f" The same goes for {row['more']} more {'product' if row['more'] == 1 else 'products'} in this record." if row["more"] else ""
    # A product with several lines has a fix in each of them. Who runs 3.0 is not helped by the fix of 4.1.
    each = row.get("each") or {}
    each = each if len(set(each.values())) > 1 and len(each) == len(row["old"]) else {}
    if group := row.get("group"):
        n, newest = len(group), max(row["old"], key=number)
        return {"title": f"Updated {row['product']}{row.get('only') or ''} to {newest}? It is still affected by at least {n} vulnerabilities.",
                "happened": f"{_up(row['author'])} corrected {n} records at nearly the same time, on {_day(row['now'][0])}: {_list(group) if n < 4 else f"{', '.join(group[:3])} and {n - 3} more"}. Before that they gave {_list(row['old'][-3:])} as fixed. Now they count {'those versions' if many else 'that version'} as affected{_until(row['new'], row['itself'])}.",
                "do": _advice(row["new"], row["itself"]).replace("The record names", "The records name"),
                "trail": [_dot("Before", f"{newest} fixed"), _dot(_day(row["now"][0]), f"{newest} affected", "differs"), *([_dot("Fixed now", row["new"])] if not row["itself"] else [])],
                "steps": [_step(row["was"], f"{row['record']} gave {newest} as the end of the affected range, so that version counted as fixed."),
                          _step(row["now"], f"{row['record']} counts it as affected{_until(row['new'], row['itself'])}. The other {'record' if n == 2 else 'records'} changed in the same way.")],
                "confirmed": others + ([nvd[1]] if nvd and nvd[0] == "confirmed" else []), "behind": [nvd[1]] if nvd and nvd[0] == "behind" else []}
    now = f", and names a later one for each line: {_list([f'{b} instead of {a}' for a, b in each.items()])}" if each else _until(row["new"], row["itself"])
    return {"title": f"Updated {row['product']}{row.get('only') or ''} to {' or '.join([', '.join(final[:-1]), final[-1]] if final[1:] else final)}? {'Those versions are' if final[1:] else 'It is'} still affected by {row['record']}.",
            "happened": f"Until {_day(row['now'][0])} the record gave {old} as fixed. Now it counts {'them' if many else 'that version'} as affected{now}.{more}",
            "do": f"Update to the first version without this problem in your own line: {_list(list(each.values()))}. Check which version you run." if each else _advice(row["new"], row["itself"]),
            "trail": [_dot(_day(row["was"][0]), f"{final[0]} fixed"), _dot(_day(row["now"][0]), f"{final[0]} affected", "differs"), *([_dot("Fixed now", each.get(final[0]) or row["new"])] if row["new"] and not row["itself"] else [])],
            "steps": [_step(row["was"], f"The record gave {old} as {'ends' if many else 'the end'} of the affected range, so {'these versions' if many else 'that version'} counted as fixed."),
                      _step(row["now"], f"The record counts {old} as affected{now}.")],
            "confirmed": others + ([nvd[1]] if nvd and nvd[0] == "confirmed" else []), "behind": [nvd[1]] if nvd and nvd[0] == "behind" else []}


def _now_affected(row):
    more = f" The same goes for {row['more']} more {'product' if row['more'] == 1 else 'products'}." if row["more"] else ""
    return {"title": f"Read that {row['product']} is not affected by {row['record']}? It is now listed as affected.",
            "happened": f"Until {_day(row['now'][0])} the record called {row['product']} not affected. Now it calls it affected.{more}",
            "do": "Check whether you use it, and whether you set this vulnerability aside before.",
            "trail": [_dot(_day(row["was"][0]), "Not affected"), _dot(_day(row["now"][0]), "Affected", "differs")],
            "steps": [_step(row["was"], f"The record called {row['product']} not affected."), _step(row["now"], f"The record calls {row['product']} affected.")], "confirmed": [], "behind": []}


SHORT = {"not_enough": "The fix for {o}{p} was not enough: see {n}.", "back": "{o} came back{p} as {n}.", "brought": "The fix for {o}{p} brought a new vulnerability: {n}."}


def _incomplete(row):
    o, n, proof = row["other"], row["record"], row["proof"]
    also = [r for r in row["also"] if r != n]
    more = f" {len(also)} more {'record says' if len(also) == 1 else 'records say'} the same about this fix: {_list(also[:3])}{' and others' if also[3:] else ''}." if also else ""
    out = {"title": SHORT[row["form"]].format(o=o, n=n, p=f" in {row['product']}" if row["product"] and row["product"].lower() != "n/a" else ""),
           "happened": f"On {_day(row['dates'][1])} {row['author']} published {n}. It speaks about the fix of {o}, which was published on {_day(row['dates'][0])}.{more}",
           "do": f"Read what {n} asks for, also if {o} is closed on your list.", "confirmed": [], "behind": [],
           "trail": [_dot(o, "First fix"), _dot(n, {"not_enough": "Not enough", "back": "It came back", "brought": "New problem"}[row["form"]], "differs")]}
    if proof:
        product, version, end, itself = max(proof, key=lambda x: number(x[1]))
        out |= {"title": f"Updated {product} to {version} for {o}? It is still open to {n}.",
                "happened": f"{o} named {version} as fixed. {n}, published on {_day(row['dates'][1])}, counts that version as affected{_until(end, itself)}.{more}", "do": _advice(end, itself, True),
                "trail": [_dot(o, f"{version} fixed"), _dot(n, f"{version} affected", "differs"), *([_dot("Fixed now", end)] if end and not itself else [])],
                "confirmed": [_place(row["newest"], "Version lists of both records", f"{o} ends its affected range at {version}, and {n} counts {version} as affected.")]}
    if row["silent"]:
        out["behind"] = [_place(row["before"], f"The record of {o}", f"Does not name {n}, so whoever reads only that one does not learn about it.")]
    out["steps"] = [_step(row["before"], f"{o} was published" + (f", with {_list(list(dict.fromkeys(x[1] for x in proof))[:4])} as the end of an affected range." if proof else "."), row["dates"][0]),
                    _step(row["newest"], f"{n} says: “{row['sentence'][:330]}”", row["dates"][1])]
    return out


def report(state, captures, asked=()):
    """Every row as news: what happened, how much it matters, who says so, who is behind, what to do, and the files behind it.
    `asked` are the records that the visitor named: about those, old news is an answer too."""
    from . import early, marks
    feed, digest = _captured(state, captures, KEV_CHECK)
    linked, out, found = pairs(state, captures), [], what.projects(state, captures)
    for row in [*together(rows(state, captures)), *linked]:
        text = _incomplete(row) if row["kind"] == "incomplete" else _withdrawn(row, state, captures) if row["kind"] == "withdrawn" else _now_affected(row)
        rating, listed = _rating(row["doc"]), _exploited(row["record"], state, feed)
        earlier = _exploited(row["other"], state, feed) if row["kind"] == "incomplete" else None
        heavy = bool(listed or earlier or _use(row["doc"]) == "active") or _level(rating) < 2
        places = list(dict.fromkeys(c["publisher"] for c in text["confirmed"]))
        verb = f"published {row['record']}" if row["kind"] == "incomplete" else "corrected the record"
        said = f"{_up(row['author'])} {verb} on {_day(text['steps'][1]['at'])}." + (
            " The version lists of both records confirm it." if row["kind"] == "incomplete" and places else f" It is also in {_list(places)}." if places else " No second place was found yet, so this stands on one source.")
        text["behind"] = [*text["behind"], *_hollow_place(row["newest"])]
        out.append({"id": "f:" + row["key"], "kind": row["kind"], "level": "alert" if places and heavy else "confirmed" if places else "single", "record": row["record"], "records": (row.get("also") or row.get("group") or [row["record"]])[:60],
                    "title": clean(text["title"], 400), "happened": clean(text["happened"], 700), "impact": clean(_impact(row["doc"], rating, listed, row.get("other"), earlier, marks.marked(row["doc"])), 500), "said": clean(said, 400), "do": clean(text["do"], 400),
                    "rating": clean(rating[0], 40) if rating else None, "exploited": True if listed or earlier else listed, "who": _who(row["doc"]), **_known(row["doc"], found, row["product"], row.get("docs") or ()), "trail": text["trail"], "steps": text["steps"], "confirmed": text["confirmed"][:6], "behind": text["behind"][:6]})
    out += [{"id": "f:" + sha256(f"{r['record']}|{r['kind']}".encode())[:12], **r, **{k: clean(r[k], n) for k, n in (("title", 400), ("happened", 700), ("impact", 500), ("said", 400), ("do", 400))}, "rating": clean(r["rating"], 40) if r["rating"] else None}
            for r in early.rows(state, captures, feed if isinstance(feed, dict) else None, digest, found, asked)]
    # The order uses facts that others state, in this fixed turn: used in attacks according to the record or CISA, confirmed in a second place and heavy,
    # the rating, and then the newest.
    counted = early.heard(state, captures)
    # `file` is the address that was read, where the link for a reader opens another page than that.
    out = [{**r, "heard": mentions(r["record"], counted), **{k: [{**x, "file": x.get("file")} for x in r[k]] for k in ("steps", "confirmed", "behind")}} for r in out]
    level = lambda r: _level((r["rating"],) if r["rating"] else None)      # noqa: E731
    out.sort(key=lambda r: r["steps"][-1]["at"] if r["kind"] not in {"attacked", "fresh"} else r["steps"][0]["at"], reverse=True)
    out.sort(key=lambda r: (r["exploited"] is not True and r["kind"] != "attacked", r["level"] != "alert", r["level"] != "confirmed" and level(r) > 1, level(r)))
    return out[:MAX_ROWS]


def schema(text, arr, opt, boolean, number):
    """The strict shape, mirrored in src/lib/sil.schema.ts."""
    place = {"publisher": text(160), "text": text(300), "url": text(600), "sha256": text(64), "file": opt(text(600))}
    return arr({"id": text(20), "kind": text(20), "level": text(10), "record": text(40), "records": arr(text(40), 60), "title": text(400), "happened": text(700), "impact": text(600), "said": text(400), "do": text(400), "rating": opt(text(40)), "exploited": opt(boolean), "who": text(700), "what": opt(text(600)), "heard": opt(text(400)), "effect": opt(effects.schema(text, arr, opt, number)), "names": arr(text(200), 24), "use": opt(text(80)), "affected": versions.schema(text, arr, opt, boolean), "about": arr({"publisher": text(160), "url": text(600), "of": text(4)}, 6), "trail": arr({"name": text(40), "value": text(40), "state": text(10)}, 3),
                "steps": arr({"at": text(40), "text": text(400), "url": text(600), "sha256": text(64), "file": opt(text(600))}, 2), "confirmed": arr(place, 6), "behind": arr(place, 6)}, MAX_ROWS)
