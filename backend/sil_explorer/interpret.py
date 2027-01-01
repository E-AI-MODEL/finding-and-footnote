"""Deterministic interpretation of a user question. No model call.

The question is reduced to a research scope: identifiers, the fields the user
asks about and, when no identifier is named, the discovery routes that fit the
topic. Nothing in the question can change budgets, hosts or permissions.
The vocabulary is English: field words, publication names and periods.
"""
from __future__ import annotations

import re
import unicodedata

GHSA = re.compile(r"\bGHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\b", re.I)
CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
URL = re.compile(r"https?://[^\s<>\"']+", re.I)
# A package URL names one package in one ecosystem: pkg:npm/axios, pkg:pypi/django@4.2.
PURL = re.compile(r"(?<![\w.-])pkg:([a-z][a-z0-9.+-]{1,20})/([a-z0-9@%._/-]{1,80})", re.I)
ECOSYSTEMS = {"npm": "npm", "pypi": "pip", "pip": "pip", "maven": "maven", "golang": "go", "go": "go", "cargo": "rust",
              "rust": "rust", "gem": "rubygems", "rubygems": "rubygems", "nuget": "nuget", "composer": "composer",
              "hex": "erlang", "pub": "pub", "swift": "swift", "githubactions": "actions"}
MIN_QUESTION = 2
MAX_QUESTION = 600
# Loosely typed identifiers, as people type them in a search box: "cve 2021 44228", "2021-44228",
# "ghsa jfh8 c2jp 5v3q". They are rewritten to the canonical form before anything else reads the text.
LOOSE_CVE = re.compile(r"\bCVE[\s_:-]*((?:19|20)\d{2})[\s_-]*(\d{4,7})\b", re.I)
BARE_CVE = re.compile(r"(?<![\w.-])((?:19|20)\d{2})-(\d{4,7})(?![\w-])")
LOOSE_GHSA = re.compile(r"\bGHSA((?:[\s_-]+[23456789cfghjmpqrvwx]{4}){3})\b", re.I)
MAX_IDENTIFIERS = 3
# What a phone, a document or another keyboard makes of plain signs: every kind of dash, full-width signs, and signs without a width.
PLAIN = {**dict.fromkeys([*range(0x2010, 0x2016), 0x2212, 0xFE58, 0xFE63], "-"), **{0xFF01 + i: chr(0x21 + i) for i in range(94)},
         **dict.fromkeys([0xAD, *range(0x200B, 0x200E), 0x2060, 0xFEFF])}
LETTERS = str.maketrans({"ø": "o", "Ø": "O", "æ": "ae", "Æ": "AE", "ß": "ss", "ł": "l", "Ł": "L", "đ": "d", "Đ": "D"})
# A name may start with a number: 7-zip, 3CX, 1Password. "24h" and "2nd" are no names.
WORD = re.compile(r"(?<![a-z0-9.+-])\d{1,4}-?[a-z][a-z0-9.+-]{1,30}|[a-z][a-z0-9.+-]{1,30}")
COUNTED = re.compile(r"\d+-?(?:st|nd|rd|th|hrs?|hours?|days?|weeks?|months?|years?)")

# Hosts whose URLs name a record this service can address through a reviewed route.
KNOWN_URL_HOSTS = {"nvd.nist.gov", "github.com", "osv.dev", "www.cve.org", "cve.org", "www.cisa.gov", "api.osv.dev"}

# The words that name a field. Longer phrases are read first, so "remediation due date" is a deadline and
# "remediation" on its own is the required action.
FOCUS = {
    "deadline": ("remediation due date", "remediation deadline", "remediation date", "remediation due", "due date",
                 "duedate", "deadline", "patch due", "action due", "patch by", "due"),
    "instruction": ("required action", "instruction", "mitigation", "remediation", "workaround", "guidance", "advice"),
    "versions": ("affected version", "affected range", "version range", "affected", "version", "range", "fixed in",
                 "fixed", "patched"),
    "severity": ("severity", "cvss", "score", "vector", "critical", "epss", "cwe", "weakness"),
    "status": ("withdrawn", "rejected", "status", "ransomware"),
    # No publisher keeps a list of zero-days. What CISA lists as exploited is the closest dated public record.
    "exploited": ("zero day", "zero-day", "zeroday", "0 day", "0-day", "0day", "exploited in the wild", "in the wild",
                  "actively exploited", "known exploited", "exploited"),
}
FOCUS_LABEL = {"deadline": "remediation due date", "instruction": "required action", "versions": "affected versions",
               "severity": "severity", "status": "status", "exploited": "listed as exploited by CISA"}
# The publications a question can name, in the words people use for them. The order in which a question
# names them is kept: "CISA -> NVD" and "NVD -> CISA" are different questions.
PUBLISHERS = {
    "issues": ("GitHub issues", ("github issues", "github issue", "issue trackers", "issue tracker", "issues", "issue")),
    "github": ("GitHub Advisory Database", ("github advisory database", "github advisories", "github advisory",
                                            "advisory database", "github")),
    "cisa-ics": ("CISA ICS", ("cisa ics", "ics advisories")),
    "euvd": ("EUVD", ("enisa", "euvd")),
    "msrc": ("Microsoft MSRC", ("microsoft msrc", "msrc")),
    "redhat": ("Red Hat", ("red hat", "redhat")),
    "ubuntu": ("Ubuntu", ("ubuntu",)),
    "suse": ("SUSE", ("suse",)),
    "exploitdb": ("Exploit-DB", ("exploit-db", "exploitdb")),
    "metasploit": ("Metasploit", ("metasploit",)),
    "cisa": ("CISA KEV", ("cisa kev", "kev catalog", "cisa", "kev")),
    "nvd": ("NVD", ("nvd", "nist")),
    "cve": ("CVE Program", ("cve program", "cve-program", "cve list", "cve.org", "mitre")),
    "osv": ("OSV.dev", ("osv.dev", "osv")),
    "epss": ("FIRST EPSS", ("first epss", "first.org")),
}
PERIOD = re.compile(r"\b(?:last|past|previous)\s+(?:(\d{1,3})\s+)?(hour|hours|day|days|week|weeks|month|months)\b")
MAX_WINDOW_DAYS = 30     # the engine refuses a longer window
MIN_HOURS = 12           # the shortest period a run looks back
STOP = set("""a an and or of in on to is are was were be been being that this these those also for with as at by from into
about did do does done has have had same other others source sources publication publications publisher publishers changed
change changes revised revision revisions reach reached downstream upstream between describe describes security information
vulnerability vulnerabilities vuln vulns advisory advisories vendor vendors product products which what where when how why who
whose difference differences differ differs different discrepancy discrepancies mismatch mismatches conflict conflicts
conflicting software later earlier record records database databases field fields value values date dates the it its if no
not so up my me us we you your i they them their there here cve cves ghsa id ids identifier identifiers number numbers new
newest latest recent recently update updates updated modified missed missing miss find finds found search check checks compare
compares compared show shows showing shown list lists listed tell give get see look track trace follow followed propagate
propagated propagation copy copies copied mirror mirrors still yet everywhere anywhere elsewhere somewhere all any every each
both either neither only just more most many much some per across over out than then now current currently today old older
outdated stale behind lag lags lagging before after since until while during within can could should would will may might
must agree agrees disagree disagrees match matches matching entry entries catalog catalogue known exploited actively active
exploitation published publish publishes one two three first second vs versus but because however anything something nothing
day days week weeks month months last past previous please""".split())


def _phrase(word):
    """A vocabulary word as people write it: whole words only, with or without a plural ending."""
    return re.compile(r"(?<![a-z0-9])" + re.escape(word) + r"(?:e?s)?(?![a-z0-9])")


FOCUS_PHRASES = sorted(((word, name) for name, words in FOCUS.items() for word in words), key=lambda p: -len(p[0]))


def _focus(folded):
    """The fields a text asks about, and the text without the words that named them."""
    found, rest = set(), folded
    for word, name in FOCUS_PHRASES:
        pattern = _phrase(word)
        if pattern.search(rest):
            found.add(name)
            rest = pattern.sub(lambda m: " " * len(m.group()), rest)
    return [name for name in FOCUS if name in found], rest


def _named(folded):
    """Publications named in the text, in the order they appear; whether a direction is given; the text without them."""
    found, rest = [], folded
    for key, (_, words) in PUBLISHERS.items():
        for word in words:
            m = re.search(r"(?<![a-z0-9])" + re.escape(word) + r"(?![a-z0-9])", rest)
            if m:
                found.append((m.start(), m.end(), key))
                rest = rest[:m.start()] + " " * (m.end() - m.start()) + rest[m.end():]
                break
    found.sort()
    directed = len(found) >= 2 and bool(re.search(r"->|=>|>| to ", folded[found[0][1]:found[1][0]]))
    return [key for _, _, key in found], directed, rest


def _period(folded):
    m = PERIOD.search(folded)
    if not m:
        return None, None, False, folded
    unit, hours = m.group(2), None
    if unit.startswith("hour"):
        asked = int(m.group(1) or 1)
        days, hours = -(-asked // 24), max(MIN_HOURS, asked) if asked < 24 else None
    else:
        days = int(m.group(1) or 1) * (1 if unit.startswith("day") else 7 if unit.startswith("week") else 30)
    return max(1, min(MAX_WINDOW_DAYS, days)), hours, days > MAX_WINDOW_DAYS, folded[:m.start()] + " " * (m.end() - m.start()) + folded[m.end():]


def _package(text):
    """The package a package URL names, or None. Version and qualifiers are left out."""
    m = PURL.search(text)
    if not m:
        return None, text
    name = m.group(2).split("@", 1)[0] if not m.group(2).startswith("@") else "@" + m.group(2)[1:].split("@", 1)[0]
    name = name.replace("%40", "@").strip("/")
    ecosystem = m.group(1).lower()
    if not name or len(name) > 60:
        return None, text
    return {"ecosystem": ECOSYSTEMS.get(ecosystem, ecosystem), "name": name, "purl": f"pkg:{ecosystem}/{name}"}, PURL.sub(" ", text)


def canonical(text):
    """Rewrite loosely typed CVE and GHSA numbers to their canonical form."""
    def ghsa(match):
        return "GHSA-" + "-".join(re.findall(r"[0-9a-z]{4}", match.group(1).lower()))
    parts = URL.split(text)          # links keep their own spelling
    links = URL.findall(text)
    out = []
    for i, part in enumerate(parts):
        part = LOOSE_CVE.sub(r"CVE-\1-\2", part)
        part = BARE_CVE.sub(r"CVE-\1-\2", part)
        out.append(LOOSE_GHSA.sub(ghsa, part))
        if i < len(links):
            out.append(links[i])
    return "".join(out)


def _unread(text):
    """The words in letters that cannot be searched for here, such as Cyrillic or Chinese."""
    return [w for w in text.split() if any(ch.isalpha() and not ch.isascii() for ch in unicodedata.normalize("NFKD", w.translate(LETTERS)))]


def _fold(text):
    return unicodedata.normalize("NFKD", text.translate(LETTERS)).encode("ascii", "ignore").decode("ascii").lower()


def clean_note(words):
    return f"Not searched for, because only Latin letters can be read here: {' '.join(words)[:120]}"


def interpret(question):
    """Return the research scope for a question, or raise ValueError for unusable input."""
    if not isinstance(question, str):
        raise ValueError("question must be text")
    text = canonical(" ".join(question.translate(PLAIN).split()))
    if not MIN_QUESTION <= len(text) <= MAX_QUESTION or any(ord(ch) < 32 for ch in text):
        raise ValueError("question length")
    cves = sorted({m.upper() for m in CVE.findall(text)})
    ghsas = sorted({"GHSA" + m[4:].lower() for m in GHSA.findall(text)})
    identifiers = (cves + ghsas)[:MAX_IDENTIFIERS]
    dropped = (cves + ghsas)[MAX_IDENTIFIERS:]
    ignored_urls = []
    for url in URL.findall(text):
        host = re.sub(r"^https?://", "", url, flags=re.I).split("/", 1)[0].lower()
        if host not in KNOWN_URL_HOSTS or not (CVE.search(url) or GHSA.search(url)):
            ignored_urls.append(host[:80])
    package, without_package = _package(URL.sub(" ", text))
    folded = _fold(without_package.replace("→", " -> ").replace("⇒", " -> "))
    blank = lambda m: " " * len(m.group())  # noqa: E731
    publishers, directed, plain = _named(CVE.sub(blank, GHSA.sub(blank, folded)))
    window_days, window_hours, too_long, plain = _period(plain)
    focus, plain = _focus(plain)
    if identifiers:
        focus = [f for f in focus if f != "exploited"]      # one record is checked in full, its CISA entry included
    if "cisa" in publishers and "kev" in folded and not focus and not identifiers and len(publishers) == 1:
        focus = ["deadline"]          # "kev" on its own asks about the catalogue's deadlines, as before
    keywords = []
    for w in WORD.findall(plain):
        w = w.strip(".+-")
        if len(w) >= 2 and w not in STOP and w not in keywords and not COUNTED.fullmatch(w):
            keywords.append(w)
    keywords = [package["purl"][:40]] if package else keywords[:3]
    if identifiers:
        mode = "identifier"
    elif keywords:
        mode = "keyword"
    else:
        mode = "topic"
    unread = _unread(URL.sub(" ", text))
    # A search for everything recent is no answer to a name that could not be read.
    if mode == "topic" and (unread or not (focus or publishers or window_days or re.search(r"[a-z]{2}", folded))):
        raise ValueError("no product name or number that can be read")
    return {"mode": mode, "identifiers": identifiers, "focus": focus, "focus_labels": [FOCUS_LABEL[f] for f in focus],
            "keywords": keywords if mode == "keyword" else [],
            "package": package if mode == "keyword" else None,
            "publishers": publishers, "publisher_labels": [PUBLISHERS[k][0] for k in publishers], "directed": directed,
            "window_days": window_days, "window_hours": window_hours,
            "not_examined": ([f"You named more than {MAX_IDENTIFIERS} IDs. Not checked: {', '.join(dropped)}"] if dropped else [])
            + ([f"This link was not opened because the site is not on the source list: {h}" for h in sorted(set(ignored_urls))][:3])
            + ([clean_note(unread)] if unread else [])
            + ([f"The longest period is {MAX_WINDOW_DAYS} days. Older changes were not searched for."] if too_long else [])}
