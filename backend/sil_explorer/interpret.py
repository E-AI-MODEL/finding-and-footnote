"""Deterministic interpretation of a user question. No model call.

The question is reduced to a research scope: identifiers, the fields the user
asks about and, when no identifier is named, the discovery routes that fit the
topic. Nothing in the question can change budgets, hosts or permissions.
"""
from __future__ import annotations

import re
import unicodedata

GHSA = re.compile(r"\bGHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\b", re.I)
CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
URL = re.compile(r"https?://[^\s<>\"']+", re.I)
MIN_QUESTION = 2
MAX_QUESTION = 600
# Loosely typed identifiers, as people type them in a search box: "cve 2021 44228", "2021-44228",
# "ghsa jfh8 c2jp 5v3q". They are rewritten to the canonical form before anything else reads the text.
LOOSE_CVE = re.compile(r"\bCVE[\s_:-]*((?:19|20)\d{2})[\s_-]+(\d{4,7})\b", re.I)
BARE_CVE = re.compile(r"(?<![\w.-])((?:19|20)\d{2})-(\d{4,7})(?![\w-])")
LOOSE_GHSA = re.compile(r"\bGHSA((?:[\s_-]+[23456789cfghjmpqrvwx]{4}){3})\b", re.I)
MAX_IDENTIFIERS = 3

# Hosts whose URLs name a record this service can address through a reviewed route.
KNOWN_URL_HOSTS = {"nvd.nist.gov", "github.com", "osv.dev", "www.cve.org", "cve.org", "www.cisa.gov", "api.osv.dev"}

FOCUS = {
    "deadline": ("deadline", "termijn", "due date", "duedate", "einddatum", "uiterste datum", "hersteltermijn",
                 "remediation date", "hersteldatum", "kev"),
    "instruction": ("instructie", "instruction", "required action", "vereiste actie", "maatregel", "advies",
                    "aanwijzing", "mitigatie", "mitigation", "remediation"),
    "versions": ("versie", "version", "getroffen", "affected", "bereik", "range", "scope", "reikwijdte", "fixed",
                 "gepatcht", "patched", "kwetsbare versies"),
    "severity": ("ernst", "severity", "cvss", "score", "vector", "kritiek", "critical", "epss", "cwe"),
    "status": ("ingetrokken", "withdrawn", "rejected", "afgewezen", "status", "ransomware"),
}
FOCUS_LABEL = {"deadline": "de deadline", "instruction": "wat je moet doen", "versions": "kwetsbare versies",
               "severity": "de ernst", "status": "de status"}
STOP = set("""de het een en of van in op te is dat die dit deze ook naar voor met als aan bij er nog niet wel door om tot uit
over zijn was werd wordt worden heeft hebben kan kunnen andere ander dezelfde elders terecht aangekomen overgenomen beschrijven
bronnen bron publicatie publicaties record records database databases wijziging gewijzigde aangepaste kwam staat klopt ook daar
the a an and or of in on to is are was were that this these those also for with as at by from into about did do does has have
same other source sources publication publications changed change revised reach reached downstream upstream between describe
security beveiliging beveiligings informatie information vulnerability kwetsbaarheid advisory advisories vendor leverancier
welke which what wat waar where when wanneer hoe how waarom why verschil verschillen difference differences
softwareversies software versies versions later latere eerder eerdere zelfde
cve ghsa aangepast gewijzigd veranderd nieuw nieuwe update updates gemist gemiste missen mist zoek zoeken vind vinden
check controleer alle alles lek lekken overal ergens iets we je ik ze nu al zo it be if no so up my me us""".split())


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


def _fold(text):
    return unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii").lower()


def interpret(question):
    """Return the research scope for a question, or raise ValueError for unusable input."""
    if not isinstance(question, str):
        raise ValueError("question must be text")
    text = canonical(" ".join(question.split()))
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
    folded = _fold(URL.sub(" ", text))
    focus = [name for name, words in FOCUS.items() if any(w in folded for w in words)]
    words = [w for w in re.findall(r"[a-z][a-z0-9.+-]{1,30}", CVE.sub(" ", GHSA.sub(" ", folded)))
             if w not in STOP and not any(w in vocab or any(v in w for v in vocab) for vocab in FOCUS.values())]
    keywords = []
    for w in words:
        if w not in keywords:
            keywords.append(w)
    keywords = keywords[:3]
    if identifiers:
        mode = "identifier"
    elif keywords:
        mode = "keyword"
    else:
        mode = "topic"
    return {"mode": mode, "identifiers": identifiers, "focus": focus, "focus_labels": [FOCUS_LABEL[f] for f in focus],
            "keywords": keywords if mode == "keyword" else [],
            "not_examined": ([f"Je noemde meer dan {MAX_IDENTIFIERS} nummers. Niet bekeken: {', '.join(dropped)}"] if dropped else [])
            + ([f"Deze link is niet geopend, omdat de site niet op de lijst met bronnen staat: {h}" for h in sorted(set(ignored_urls))][:3])}
