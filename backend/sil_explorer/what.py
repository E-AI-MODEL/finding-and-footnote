"""What the product is. A CVE record names it and does not explain it, so the explanation comes from open lists, each with its address.

In this order, and never by guessing:
  1. the record itself, when it says what the product is ("X is a tool for ...") or that it is a plugin for WordPress, Joomla and the like;
  2. endoflife.date and Homebrew (`products.py`), when the name fits and the maker or the home page fits as well;
  3. the words that the project uses for itself on GitHub, for a repository that the record points to. One search covers several.
Without any of these the reader learns only whose product it is, and that none of these lists explains it.
"""
from __future__ import annotations

import re

from . import who
from .conclude import clean
from .products import APPS, KNOWN, PROGRAMS

REPOS = 8                 # repositories asked for in one search; GitHub limits its length
ASKED = re.compile(r"^What projects are: capture ([0-9a-f]{64})$")
HOSTS = ("WordPress", "Joomla", "Drupal", "Jenkins", "Moodle", "TYPO3", "Magento")
PLACES = (("wordpress.org/plugins", "plugin", "WordPress"), ("wordpress.org/themes", "theme", "WordPress"), ("drupal.org/project", "module", "Drupal"))      # where a record says that it can be got
_SITE = r"(WordPress|Joomla|Drupal|Jenkins|Moodle|TYPO3|Magento)!?"
_PART = r"(plug-?in|theme|extension|module|component|add-?on)"
ADDED = (re.compile(rf"\b{_PART} for {_SITE}", re.I), re.compile(rf"\b{_SITE} (?:[\w-]+ )?{_PART}\b", re.I))
# What may follow a known name without making it another product: a version, an edition, a kind of processor.
REST = re.compile(r"(?:v?\d[\w.]*|version|versions|release|r\d|sp\d?|service|pack|cu\d*|gdr|for|x64|x86|arm64|based|32|64|bit|systems?|lts|esr|edition|enterprise|cumulative|update|server|core|installation|rhel|and|later)$", re.I)
# Our own words for terms that these lists take for granted. They explain a word, never a product.
WORDS = (("software forge", "A software forge is a site where developers keep their code and work on it together."),
         ("message broker", "A message broker passes messages from one program to another."),
         ("reverse proxy", "A reverse proxy stands in front of a website and passes visitors on."),
         ("connection pooler", "A connection pooler lets many users share a few database connections."),
         ("hypervisor", "A hypervisor runs several virtual computers on one machine."),
         ("identity provider", "An identity provider handles signing in for other programs."),
         ("sandbox", "A sandbox runs code that is not trusted, apart from the rest."))
NOBODY = {"", "na", "unknown", "unspecified"}


def norm(text):
    return re.sub(r"[^a-z0-9]", "", str(text).lower())


def _words(text):
    return re.findall(r"[A-Za-z0-9.+#]+", str(text))


TITLES = {norm(t): t for t in KNOWN}
# Names under which records know a listed product. ActiveMQ 5 and 6 are what endoflife.date calls Classic.
TITLES |= {also: t for also, t in (("cpython", "Python"), ("node", "Node.js"), ("apacheactivemq", "Apache ActiveMQ Classic"), ("apacheactivemqbroker", "Apache ActiveMQ Classic"), ("apacheactivemqall", "Apache ActiveMQ Classic"), ("giteaopensourcegitserver", "Gitea")) if t in KNOWN}
# Makers with open source projects in their own account on GitHub. A repository there counts only when its own line repeats the product's name.
ACCOUNTS = {"apache": "apache", "oracle": "oracle"}
CPES = {tuple(c): t for t, row in KNOWN.items() for c in row[3]} | {("linux", "linux"): "Linux Kernel"}      # the kernel names itself so


def _fits(vendor, title):
    """Is this the title of a product of this maker?"""
    v, t = who._plain(vendor), norm(title)
    if v in NOBODY or len(v) < 2:
        return False
    return v == t or t.startswith(v) or v.startswith(t) or any(c[0] == v or (min(len(c[0]), len(v)) > 3 and (c[0].startswith(v) or v.startswith(c[0]))) for c in KNOWN[title][3]) or bool(len(v) > 3 and v in norm(KNOWN[title][2]))


def known(vendor, product):
    """The title in endoflife.date, or None."""
    for part in (product, *re.split(r"\s+and\s+|\s+/\s+|,\s*", str(product))):
        n, v = norm(part), norm(vendor)
        if len(n) < 2:
            continue
        for cv, cp in ((norm(vendor), n), (who._plain(vendor), n), (v, n.removeprefix(v))):
            if (cv, cp) in CPES:
                return CPES[cv, cp]
        for name in (n, v + n):
            if name in TITLES and _fits(vendor, TITLES[name]):
                return TITLES[name]
        for whole in (_words(part), _words(vendor) + _words(part)):
            for size in range(len(whole) - 1, 0, -1):
                title = TITLES.get(norm("".join(whole[:size])))
                if title and all(REST.match(w.strip(".")) for w in whole[size:]) and _fits(vendor, title):
                    return title
    return None


def _entries(doc):
    from . import fixes
    return [(k, e) for k, e in fixes._entries(doc).items() if norm(k[1] or k[2]) not in NOBODY]


def _addresses(doc):
    cna = (doc.get("containers") or {}).get("cna") or {}
    return [str(r.get("url")) for r in cna.get("references") or [] if isinstance(r, dict)] + [str(a.get(k)) for a in cna.get("affected") or [] if isinstance(a, dict) for k in ("repo", "packageURL", "collectionURL") if a.get(k)]


def _listed(vendor, names, doc):
    """(kind of page, page, description) from Homebrew. A name alone proves nothing, so the home page has to fit the record too."""
    said = " ".join(_addresses(doc)).lower()
    for n in dict.fromkeys(x for name in names for x in (norm(name), norm(vendor) + norm(name))):
        for kind, rows in (("formula", PROGRAMS), ("cask", APPS)):
            if n in rows:
                page, text, home = rows[n]
                site = "/".join(home.split("/")[:3]) if home.startswith("github.com/") else home.split("/")[0]
                v = who._plain(vendor)
                if (site.count(".") and site != "github.com" and site in said) or (len(v) > 3 and v not in NOBODY and v in norm(home)):
                    return kind, page, text
    return None


def repository(doc):
    """The project's own repository on GitHub, when the record points to it. A repository of a finder or with a proof of concept does not count."""
    names = {norm(x) for k, _ in _entries(doc) for x in (k[1], k[2], k[2].split("/")[-1])} - NOBODY
    makers = {x for k, _ in _entries(doc) for x in (norm(k[0]), who._plain(k[0]))} - NOBODY
    best = {}
    for url in _addresses(doc):
        m = re.search(r"(?:github\.com/|pkg:github/)([A-Za-z0-9][\w.-]{0,38})/([\w.-]{1,100}?)(?:\.git)?(?=[/@?#]|$)", url)
        if not m or m[1].lower() in {"advisories", "cveproject", "github", "orgs", "user-attachments"}:
            continue
        score = 3 if "/security/advisories/GHSA-" in url and m[1].lower() != "github" else 2 if norm(m[2]) in names else 1 if norm(m[1]) in makers else 0
        if score:
            key = f"{m[1]}/{m[2]}"
            best[key] = max(best.get(key, 0), score)
    if best:
        return max(best, key=best.get)
    key = next((k for k, _ in _entries(doc)), None)
    account = ACCOUNTS.get(who._plain(key[0]).removesuffix("software")) if key else None
    return f"{account}/{'-'.join(_words(re.sub(rf'^{account} ', '', _plainly(key[1] or key[2]), flags=re.I))).lower()}" if account else None


def look(p, docs):
    """One search for the projects that these records point to. What was asked before in this run is not asked again."""
    state = p.ledger.read()["state"]
    asked = getattr(p, "projects_asked", set())
    rest = [r for r in dict.fromkeys(repository(d) for d in docs) if r and r.lower() not in asked][:REPOS]
    while rest and len(" ".join(f"repo:{r}" for r in rest)) > 250:
        rest.pop()
    if not rest or not p.can_act() or sum(1 for a in state["attempts"].values() if str(a["query"]).startswith("What projects are")) >= 3:
        return
    p.projects_asked = asked | {r.lower() for r in rest}
    cap = p.fetcher.get("api.github.com", "/search/repositories", [("q", " ".join(f"repo:{r}" for r in rest)), ("per_page", REPOS)])
    said = f"capture {cap.sha256}" if cap.status == "observed" else f"search failed, {cap.status}"
    p.finish(p.reserve(p.source("https://api.github.com/search/repositories", "GitHub repository search", "github-search"), f"What projects are: {said}"), "no_result" if cap.status == "observed" else cap.status, [])


def projects(state, captures):
    """{repository: GitHub's entry} from the captured answers of this run."""
    import json
    from pathlib import Path

    from .conclude import sha256
    out = {}
    for a in state["attempts"].values():
        if m := ASKED.match(str(a["query"])):
            try:
                raw = (Path(captures) / f"{m[1]}.bin").read_bytes()
                items = json.loads(raw).get("items") if sha256(raw) == m[1] else []
            except (OSError, ValueError, AttributeError):
                continue
            out.update({str(i["full_name"]).lower(): i for i in items or [] if isinstance(i, dict) and i.get("full_name") and i.get("private") is not True})
    return out


def _stop(text):
    return text if text.endswith((".", "!", "?")) else text + "."


def _itself(doc, name):
    """The sentence in which the record says what this product is. A sentence about the vulnerability is another matter."""
    from . import fixes
    for text in fixes._texts(doc)[1:]:
        for sentence in re.split(r"(?<=[.!?])\s+|\n+", re.sub(r"[`*]", "", str(text or ""))[:3000])[:3]:
            m = re.match(r"(?:The )?(.{2,60}?)(?: \([^)]{1,30}\))?,? is (?:an?|the) (?!.{0,40}(?:vulnerab|issue|flaw|weakness|bug))", sentence)
            if m and 25 < len(sentence) < 330 and (norm(m[1]) in {norm(name), norm(name.split("/")[-1])} or min(len(norm(m[1])), len(norm(name))) > 3 and (norm(m[1]).startswith(norm(name)) or norm(name).startswith(norm(m[1])))) \
                    and not re.search(r"\b(?:vulnerab\w*|affected|attackers?|exploit\w*|allows? an? |prone to|CVE-)\b", sentence, re.I):
                return sentence.strip()
    return None


def _part(doc, name):
    """("plugin", "WordPress") when the record says that this is a part for another program."""
    from . import fixes
    said = " ".join(str(t or "") for t in fixes._texts(doc))
    for form in ADDED:
        if m := form.search(said):
            site = next(h for h in HOSTS if norm(h) in {norm(m[1]), norm(m[2])})
            kind = m[2] if norm(m[1]) == norm(site) else m[1]
            return (kind.lower(), site) if norm(name) != norm(site) else None
    where = " ".join(_addresses(doc)).lower()
    return next(((kind, site) for place, kind, site in PLACES if place in where and norm(name) not in {norm(site), norm(site) + "core"}), None)


def _plainly(name):
    """The name without its version and edition at the end."""
    return re.sub(r"(?:\s+\([^)]*\)|\s+for RHEL \d+|\s+v?\d+\.[\w.]*|\s+LTS)+$", "", str(name)) or str(name)


def _tells(line, name):
    """Does this line say more than the name itself?"""
    return len({w.lower() for w in _words(line)} - {w.lower() for w in _words(name)} - {"the", "a", "an", "of", "for", "mirror", "official", "repository", "repo", "project", "source", "code", "git", "apache", "is"}) > 1


def _around(n):
    return f"{n:,}" if n < 100 else f"{round(n, -1 if n < 1000 else -2):,}"


def names(docs):
    """What these records call the software, maker first: "Apache Software Foundation Apache Tomcat". The visitor's own list is held against
    it on the device. A plugin also carries the name of the program that it is a part of."""
    out = []
    for doc in docs:
        for key, _ in _entries(doc):
            product = _plainly(key[1] or key[2])
            part = _part(doc, product)
            out.append(clean(f"{'' if who._plain(key[0]) in NOBODY else key[0]} {product}{f' {part[1]}' if part else ''}".strip(), 200))
    return list(dict.fromkeys(out))[:24]


def use(doc, product=None):
    """The short name for the button "I use this", or None when it would not be found again in `names`."""
    from . import fixes
    entries = _entries(doc)
    if not entries:
        return None
    key = next((k for k, _ in entries if fixes._name(k) == product), entries[0][0])
    plain = _plainly(key[1] or key[2])
    said = lambda text: {w.lower() for w in re.findall(r"[A-Za-z0-9]+", str(text))}      # noqa: E731
    title = known(key[0], key[1] or key[2].split("/")[-1])
    short = clean(title if title and said(title) <= said(f"{key[0]} {plain}") else plain, 80)
    return short if said(short) and said(short) <= said(names([doc])[0] if len(entries) == 1 else " ".join(names([doc]))) else None


def describe(doc, found, product=None):
    """{"text", "sources": [{"publisher", "url"}]} about this product of the record, or about the first one that it names."""
    from . import fixes
    entries = _entries(doc)
    if not entries:
        return None
    key = next((k for k, _ in entries if fixes._name(k) == product), entries[0][0])
    name, short, text, sources = clean(_plainly(re.sub(rf" {_PART} for {_SITE}$", "", fixes._name(key), flags=re.I)), 80), key[1] or key[2].split("/")[-1], "", []
    if part := _part(doc, fixes._name(key)):
        host = next((t for t in (TITLES.get(norm(part[1])), TITLES.get(norm(part[1]) + "cms")) if t), None)
        text = f"{name} is {'an' if part[0][0] in 'aeiou' else 'a'} {part[0]} for {part[1]}." + (f" {KNOWN[host][2]}" if host else "")
        sources = [("endoflife.date", f"https://endoflife.date/{KNOWN[host][0]}")] if host else []
    elif title := known(key[0], short) or next((t for m in [re.match(r"Red Hat build of (?:Apache )?(\w+)", short)] if m for t in (TITLES.get(norm(m[1])), TITLES.get("apache" + norm(m[1]))) if t), None):
        page, kind, line, _ = KNOWN[title]
        text = re.sub(r"^([\w ]+), is ", r"\1 is ", line) + (" It runs on a server." if kind == "server-app" and "server" not in line.lower() else "")
        sources = [("endoflife.date", f"https://endoflife.date/{page}")]
    elif said := _itself(doc, short):
        text, ident = said, str((doc.get("cveMetadata") or {}).get("cveId"))
        sources = [("CVE record", f"https://www.cve.org/CVERecord?id={ident}")]
    elif row := _listed(key[0], [x for x in (key[1], key[2].split("/")[-1]) if x], doc):
        text = f"{name}: {row[2][0].lower() if row[2][1:2].islower() else row[2][0]}{_stop(row[2][1:])}"
        sources = [("Homebrew", f"https://formulae.brew.sh/{row[0]}/{row[1]}")]
    if term := next((line for word, line in WORDS if word in text.lower()), None):
        text = f"{text} {term}"
    repo = repository(doc)
    entry = found.get(repo.lower()) if repo else None
    if entry and repo.lower() not in " ".join(_addresses(doc)).lower() and norm(name) not in norm(entry.get("description")):
        entry = None              # looked up by its name only, and it does not say that it is this product
    if not text and not (entry and _tells(entry.get("description") or "", name)) and who._plain(key[0]) not in NOBODY and norm(key[0]) != norm(name):
        text = f"{_stop(f'{name} is a product of {clean(key[0], 80)}')} No open list that we read explains it."
    if entry:
        own = re.sub(r":[a-z0-9_+-]+:|[^\x20-\x7e\u00a0-\u024f\u2010-\u2027]", "", str(entry.get("description") or "")).strip()
        if not text and _tells(own, name):
            text = f"The project describes itself as: “{clean(own, 220)}”."
        stars, person = entry.get("stargazers_count"), (entry.get("owner") or {}).get("type") == "User"
        licence = (entry.get("license") or {}).get("spdx_id") if isinstance(entry.get("license"), dict) else None
        facts = ([f"Its code stands on GitHub in {'the account of one person' if person else 'the account of an organisation'}"] + ([f"{_around(stars)} {'person has' if stars == 1 else 'people have'} starred it there"] if isinstance(stars, int) and stars > 0 else []))
        text = f"{text} {' and '.join(facts)}{f', under the {licence} licence' if licence and licence != 'NOASSERTION' else ''}.".strip()
        sources.append((f"{repo} on GitHub", f"https://github.com/{repo}"))
    if not text:
        return None
    return {"text": clean(text, 600), "sources": [{"publisher": clean(a, 160), "url": u} for a, u in sources[:3]]}
