"""One vulnerability record as a trace: every party, program and moment that left its mark in the public copies of it.

A single value says little about its origin. The marks around it do: who assigned it, which party changed which part,
which program wrote it, which run touched several parties at one moment, and what a change left out. All of it is read
from the records themselves. A program is only called an agent when its name is that of one; a run is "likely" automatic.
"""
from __future__ import annotations

import json
import re
import types
from collections import Counter
from datetime import datetime, timezone

from . import agent_docs as D
from . import agent_downstream as F
from . import external_sources as X
from . import marks
from . import use_ngbse
from .agent_signals import in_commit, lasted
from .conclude import clean, sha256

use_ngbse()
import sil_sources as S  # noqa: E402

CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
OFFICIAL = 14                      # the public records themselves
REQUESTS = OFFICIAL + F.REQUESTS   # and the projects that acted on them
VENDORS = ("redhat", "ubuntu", "suse", "euvd", "msrc")
PAGES = {"redhat": "https://access.redhat.com/security/cve/{0}", "ubuntu": "https://ubuntu.com/security/{0}"}
# Programs that look for or repair vulnerabilities with a language model. Matched as a whole name in credits and program names.
# Claude, Devin and Jules are first names too: alone in a credit, after "with" or before a product word they are a program.
AGENTS = re.compile(r"\b(Big Sleep|CodeMender|XBOW|AISLE|ZeroPath|Aardvark|Codex(?: Security)?|Claude (?:Code|Opus|Sonnet|Haiku|Mythos|Fable)|GitHub Copilot|ChatGPT|GPT-\d[\w.-]*|Gemini \d[\w.]*|Buttercup|Atlantis CRS"
                    r"|(?:(?<=^)|(?<=with )|(?<=using )|(?<=via ))(?:Claude|Devin|Jules|Gemini|Copilot)(?=$|[ ]?[(,;.]| AI\b)"
                    r"|(?:(?<=with )|(?<=using )|(?<=via ))(?:Claude|Devin|Jules|Gemini|Copilot)(?= and\b))")
SHOWN = 40
# What NVD's history calls a step, and where it stands in the trace.
EVENTS = (("New CVE Received", "start"), ("Initial Analysis", "control"), ("Reanalysis", "control"), ("Modified Analysis", "control"))
WEIGHTY = {"Due Date", "Description", "CVSS V3.1", "CVSS V3.0", "CVSS V4.0", "CVSS V2", "CWE", "Required Action"}


def cve_id(text):
    m = CVE.fullmatch(str(text).strip().upper())
    return m[0] if m else None


def chosen(page):
    """(CVE, project) from `CVE-…` or `CVE-…@owner/name`. The project is the one that the reader wants to follow."""
    number, _, repo = str(page).partition("@")
    return cve_id(number), repo or None


def _at(value):
    """A UTC time, also from NVD's times, which carry no zone and are UTC. A plain day stays a day at midnight."""
    try:
        at = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return (at if at.tzinfo else at.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat()


def _whole(value):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]{1,300}>", "", value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True))).strip()


def _say(value):
    return clean(_whole(value), 300)


def _apart(old, new, size=100):
    """Two values, each from shortly before the point where they start to differ."""
    old, new = _whole(old), _whole(new)
    same = next((i for i, (a, b) in enumerate(zip(old, new)) if a != b), min(len(old), len(new)))
    start = max(0, same - 30) if max(len(old), len(new)) > size else 0
    return tuple(("…" if start else "") + clean(v[start:start + size], size) + ("…" if len(v) > start + size else "") for v in (old, new))


def _many(items, limit=6):
    items = list(dict.fromkeys(items))
    return ", ".join(items[:limit]) + (f" and {len(items) - limit} more" if len(items) > limit else "")


def _and(items):
    items = list(dict.fromkeys(items))
    return items[0] if len(items) == 1 else f"{', '.join(items[:-1])} and {items[-1]}"


def _count(n, word):
    return f"{n} {word}" if n == 1 else f"{n} {word[:-1] + 'ies' if word.endswith('y') else word + 's'}"


def _parts(kind, value):
    """What an entry holds, piece by piece. A reference label holds one piece per label, so a part that is lost is seen.
    Never a shortened text: a difference can stand at the end."""
    whole = _whole(value)
    m = re.match(r"(?:[^:]{1,80}: )?(https?://\S+) Types: (.*)$", whole)
    if not m:
        return {(str(kind), whole, "")}
    return {(str(kind), m[1], label.strip()) for label in m[2].split(",") if label.strip()}


def _side(change, *words, old=False):
    """Every piece that a change took away ("Removed") or put in ("Added", and the new side of "Changed")."""
    key = "oldValue" if old or "Removed" in words else "newValue"
    return {part for d in change["details"] if d.get("action") in words and d.get(key) is not None for part in _parts(d.get("type"), d[key])}


# The kind of work behind an entry of NVD, from its name and from what it changed.
def kind_of_work(change):
    event, details = change["event"], change["details"]
    if "KEV" in event:
        return "add from another source"
    if "Translated" in event:
        return "translate"
    if "Analysis" in event or event == "Reanalysis":
        return "analyse"
    if event == "New CVE Received":
        return "take over"
    added, removed = _side(change, "Added", "Changed"), _side(change, "Removed")
    if added and removed and added <= removed:
        return "write again without a change" if added == removed else "write again with less"
    return "remove" if removed and not added else "change"


def gone(changes):
    """kind -> [(piece in words, change)] for every piece that was removed and not put back, at that moment or later."""
    out = {}
    for c in changes:
        back = {part for other in changes if other["at"] >= c["at"] for part in _side(other, "Added", "Changed")}
        left = _side(c, "Removed") | {part for part in _side(c, "Changed", old=True) if part[2]}      # a value that became another one is asked about in moved()
        for kind, what, label in sorted(left - back):
            out.setdefault(kind, []).append((f"{label}, at {what}" if label else what, c))
    return out


class Record:
    found, unread = True, []

    def __init__(self, trace, cve, fetcher, now, note, unusable, repo=None):
        self.t, self.cve, self.fetcher, self.now, self.note = trace, cve, fetcher, now, note
        self.steps, self.limits, self.n, self.missed, self.origin = [], [], 0, [], {}
        self.mark, self.taken = None, None    # the step about the mark "known exploited", and NVD's reply when it holds a later change
        self.own, self.held = None, None      # the CVE record itself and the reply that holds it
        self.work, self.names, self.programs, self.parties, self.agents, self.latest = Counter(), {}, [], [], [], {}
        self.official()
        self.history()
        self.github()
        self.vendors()
        self.follow = None
        if not self.steps:
            raise unusable(f"No public source gave a record of {cve}. Check the number, or try again in a moment.")
        self.follow = F.Follow(self, F.fixed_versions(self.own), repo)
        self.steps.sort(key=lambda s: s["at"] or "")
        self.overview()
        self.unmarked()
        self.behind()
        if self.missed:
            self.limits.append(clean(f"No record from {_many(self.missed, 12)}. It can be absent there, or the source did not answer.", 1000))
        self.limits.append("A record shows who published a value and sometimes with which program. Whether a person or an agent decided on it is only visible when it is named.")
        self.limits.append("“Likely” rests on the pattern of the times alone. The entries that show it are listed with the step.")

    # ------------------------------------------------------------ building blocks
    def get(self, name, host, path, params=(), **kw):
        self.note(f"Reading {self.cve} at {name}")
        cap = self.fetcher.get(host, path, params, **kw)
        try:
            doc = json.loads(cap.body) if cap.status == "observed" else None
        except ValueError:
            doc = None
        if doc is None:
            self.missed.append(name)
        return cap, doc

    def source(self, name, cap, url, at, entries):
        self.t.inputs.append({"kind": "record", "name": name, "url": url, "sha256": cap.sha256, "version_at": at, "status": "observed", "entries": entries, "chain": None})
        return types.SimpleNamespace(name=name, cap=cap, url=url)

    def step(self, src, stage, at, headline, note, facts, state="observed", place=None):
        self.n += 1
        shown, rows, place = [], [], place or f"Record {self.cve}"
        for k, (field, label, value, *held) in enumerate([f for f in facts if f[2]][:SHOWN]):
            own = held[0] if held else src.cap
            value = str(value)[:2000]
            oid = "obs:" + sha256(f"{self.cve}|{src.name}|{self.n}|{k}|{value}".encode())[:32]
            rows.append((oid, self.cve, f"{src.name} {self.n} {field} {k}"[:100], value, at, f"{own.url}#sha256={own.sha256}"))
            shown.append({"field": field, "label": label[:40], "value": value, "observation": oid})
        self.t.record("src:record:" + sha256(src.cap.url.encode())[:16], {"publisher": src.name, "reference": src.cap.url, "origin": src.name, "kind": "external"}, f"{self.cve} {self.n}", rows)
        made = {"id": f"record-{self.n}", "stage": stage, "state": state, "at": at, "headline": clean(headline, 400), "note": clean(note, 300), "facts": shown, "source": src.name, "url": src.url,
                "place": place, "sha256": src.cap.sha256, "raw": None, "questions": [], "kind": stage, "reason": None}
        self.steps.append(made)
        self.origin[made["id"]] = src
        return made

    def ask(self, step, missing, question, why, following, fields=None):
        self.t.paired.append((step["id"], missing, question, why, following, [f["observation"] for f in step["facts"] if fields is None or f["field"] in fields][:100]))

    def program(self, name, where, cap):
        """Keeps the name of a program, and of an agent when it is one."""
        if name:
            self.programs.append((f"{name}, {where}", cap))
            if m := AGENTS.search(name):
                self.agents.append((m[1], f"{where} names {name}", cap))

    # ------------------------------------------------------------ the CVE record
    def official(self):
        cap, doc = self.get("the CVE Program", "cveawg.mitre.org", f"/api/cve/{self.cve}")
        meta = (doc or {}).get("cveMetadata") or {}
        if meta.get("cveId") != self.cve:
            return
        self.assigner = str(meta.get("assignerShortName") or "the assigner")
        self.own, self.held = doc, cap
        box = doc.get("containers") or {}
        parts = [p for p in [box.get("cna"), *(box.get("adp") or [])] if isinstance(p, dict)]
        src = self.source("CVE Program record", cap, f"https://www.cve.org/CVERecord?id={self.cve}", _at(meta.get("dateUpdated")), len(parts))
        published = _at(meta.get("datePublished"))
        if (reserved := _at(meta.get("dateReserved"))) and published:
            self.step(src, "start", reserved, f"{self.assigner} reserved the number {self.cve}", f"It was published {lasted(reserved, published)} later. What happened in between is not public.",
                      [("party", "Assigned by", self.assigner), ("published", "Published", published[:16].replace("T", " ") + " UTC")])
        for part in parts:
            who, own = part.get("providerMetadata") or {}, part is box.get("cna")
            party, at = str(who.get("shortName") or self.assigner), _at(who.get("dateUpdated")) or published
            if who.get("orgId"):
                self.names[who["orgId"]] = party
            if at is None:
                continue
            self.parties.append((party, cap))
            if own:
                self.latest["cna"] = at
            engine = str((part.get("x_generator") or {}).get("engine") or "")
            self.program(engine, f"part of {party}", cap)
            facts = [("party", "Written by", party), ("program", "Program", engine or "not named")]
            for c in part.get("credits") or []:
                if not isinstance(c, dict) or not c.get("value"):
                    continue
                told, kind = clean(str(c["value"]), 200), str(c.get("type") or "")
                facts.append(("credit", f"Credit, {kind}" if kind else "Credit", told))
                if kind == "tool":
                    self.program(told, "credit in the CVE record", cap)
                elif m := AGENTS.search(told):
                    self.agents.append((m[1], f"the credits say “{told}”", cap))
            facts.append(("content", "Holds", _many([k for k, v in part.items() if v and k in {"affected", "descriptions", "metrics", "problemTypes", "references", "solutions", "workarounds", "timeline"}], 9)))
            title = clean(str(part.get("title") or ""), 80)
            self.step(src, "action", at, f"{party} last changed {'the main part' if own else f'its own part, “{title}”,' if title else 'its own part'} of the CVE record" + (f", with {engine}" if engine else ""),
                      "The record keeps one date per party. Earlier changes of this part are not in it.", facts)
            if own and marks.marked(doc):
                self.mark = self.step(src, "action", at, f"{party} marks {self.cve} as known to be exploited", "The mark stood in the record on this day; it can be older. It does not say how the party knows, or when the attacks took place.",
                                      [("party", "Set by", party), ("mark", "Mark in the record", marks.TAG)])

    # ------------------------------------------------------------ what NVD recorded
    def party(self, ident, event):
        if "KEV" in event:
            return "CISA KEV"
        ident = str(ident or "")
        return {"nvd@nist.gov": "NVD"}.get(ident) or self.names.get(ident) or (getattr(self, "assigner", None) if ident and ident == self.first else None) or (ident if "@" in ident else "a party that NVD gives as a number only")

    def history(self):
        cap, doc = self.get("NVD", "services.nvd.nist.gov", "/rest/json/cvehistory/2.0", [("cveId", self.cve)])
        rows = [c["change"] for c in (doc or {}).get("cveChanges") or [] if isinstance(c, dict) and isinstance(c.get("change"), dict) and c["change"].get("cveId") == self.cve]
        if not rows:
            return
        self.first = next((r.get("sourceIdentifier") for r in rows if r.get("eventName") == "New CVE Received"), None)
        changes = sorted(({"at": at, "event": str(r.get("eventName") or "Change"), "party": self.party(r.get("sourceIdentifier"), str(r.get("eventName"))),
                           "details": [d for d in r.get("details") or [] if isinstance(d, dict)]} for r in rows if (at := _at(r.get("created")))), key=lambda c: c["at"])
        src = self.source("NVD change history", cap, f"https://nvd.nist.gov/vuln/detail/{self.cve}", changes[-1]["at"], len(changes))
        for c in changes:
            self.parties.append((c["party"], cap))
            count = Counter(str(d.get("action") or "Changed").lower() for d in c["details"])
            what = ", ".join(f"{n} {word}" for word, n in count.items()) or "no change listed"
            facts = [("party", "Recorded for", c["party"]), ("work", "Kind of work", kind_of_work(c))]
            for d in c["details"]:
                old, new = d.get("oldValue"), d.get("newValue")
                facts.append(("change", f"{d.get('action')} {d.get('type')}", " → ".join(_apart(old, new, 300)) if old is not None and new is not None else _say(new if new is not None else old if old is not None else "")))
            c["step"] = self.step(src, next((stage for name, stage in EVENTS if name == c["event"]), "action"), c["at"], f"{c['party']}: {c['event']}, {what}",
                                  "NVD records the party behind each change, not the person or the program." + (f" The first {SHOWN - 2} of {len(c['details'])} values are shown." if len(facts) > SHOWN else ""), facts, place="NVD change history")
        self.nvd = cap
        if self.mark and changes[-1]["at"][:10] >= self.mark["at"][:10] and not marks.shown_in(cap.body):
            later = [c for c in changes if c["at"][:10] >= self.mark["at"][:10]]
            self.taken = self.step(src, "action", later[0]["at"], f"NVD took a change of {self.assigner} over, and its history does not mention the mark" if later[0]["party"] == self.assigner else "NVD changed its copy after that day, and its history does not mention the mark",
                                   "NVD names every change that it takes over. The mark “known exploited” is not among them.", [("change", d.get("action") or "Changed", str(d.get("type"))) for c in later for d in c["details"]] or [("change", "Change", later[0]["event"])], place="NVD change history")
        self.work = Counter(kind_of_work(c) for c in changes)
        for c in [c for c in changes if kind_of_work(c) == "translate"][:1]:
            self.ask(c["step"], "control", f"Did a person check the translation of {c['at'][:10]}?", "NVD records that the record was translated, not by which program or whether someone read the result.",
                     "Compare the translation with the English text, above all versions and product names.")
        self.moved(changes)
        self.dropped(changes)
        self.runs(src, changes)

    def moved(self, changes):
        """A value that readers act on and that became another one. Whoever copied the first may still hold it. A text in which the same words
        stand in another form is no such change."""
        words = lambda v: set(re.findall(r"\w+", _whole(v).lower()))      # noqa: E731
        for c in changes:
            for d in c["details"]:
                if d.get("action") == "Changed" and d.get("type") in WEIGHTY and d.get("oldValue") is not None and not (d["type"] == "Description" and words(d["oldValue"]) == words(d.get("newValue") or "")):
                    old, new = _apart(d["oldValue"], d.get("newValue") or "")
                    self.ask(c["step"], "scope", f"Did everyone who copied {d['type'].lower()} “{old}” get “{new}”?",
                             f"{c['party']} changed it on {c['at'][:10]}. A copy from before that day keeps the old value until someone looks again.", "Look for the old value in tickets, dashboards and advisories made before that day.")

    def dropped(self, changes):
        for kind, lost in gone(changes).items():
            by = {}
            for value, c in lost:
                by.setdefault(c["at"], []).append((value, c))
            for at, rows in by.items():
                step = rows[0][1]["step"]
                self.ask(step, "scope", f"What happened to {_count(len(rows), 'reference label' if kind == 'Reference Type' else kind if kind.isupper() else kind.lower())} that left NVD on {at[:10]}?",
                         f"Removed, and not added again in the history that was read. Such as: “{rows[0][0][:220]}”. It can have been withdrawn on purpose, or fallen out when the record was processed again.",
                         "Compare the NVD page with a copy from before that day, and ask NVD when a label or link that readers use is missing.")

    def runs(self, src, changes):
        """Patterns in the times that point to a program: several parties at one moment, or the same time of day again."""
        moments = {}
        for c in changes:
            moments.setdefault(c["at"], []).append(c)
        for at, rows in moments.items():
            who = list(dict.fromkeys(c["party"] for c in rows))
            if len(who) >= 2:
                made = self.step(src, "action", at, f"One automatic run likely wrote the entries of {_and(who)}", f"{len(rows)} entries carry the very same moment, {at[11:23]} UTC. People at different organizations do not do that by hand.",
                                 [("moment", c["party"], f"{c['event']} at {c['at'][11:23]} UTC") for c in rows], "inferred", "NVD change history")
                self.ask(made, "origin", f"What did the run of {at[:10]} do, and who checked its result?", "It touched the parts of several parties at once. The history names those parties, not the run.",
                         "Look for a notice of NVD for that day, and compare the record before and after.")
        kinds = {}
        for c in changes:
            kinds.setdefault((c["party"], c["event"]), []).append(c)
        for (party, event), rows in kinds.items():
            clock = Counter(c["at"][11:16] for c in rows)
            same = max(clock, key=lambda k: (clock[k], k))
            days = {c["at"][:10] for c in rows if c["at"][11:16] == same}
            if len(days) >= 2:
                hits = [c for c in rows if c["at"][11:16] == same]
                self.step(src, "action", hits[-1]["at"], f"A scheduled run likely brings in {event}", f"{len(hits)} of {len(rows)} entries came at {same} UTC, on {len(days)} different days.",
                          [("moment", party, f"{c['at'][:10]} {c['at'][11:19]} UTC") for c in hits], "inferred", "NVD change history")

    # ------------------------------------------------------------ GitHub
    def github(self):
        cap, rows = self.get("GitHub Advisory Database", "api.github.com", "/advisories", [("cve_id", self.cve), ("per_page", 3)])
        row = next((r for r in rows or [] if isinstance(r, dict) and r.get("cve_id") == self.cve), None) if isinstance(rows, list) else None
        if row and _at(row.get("published_at")):
            src = self.source("GitHub advisory", cap, f"https://github.com/advisories/{row['ghsa_id']}", _at(row.get("updated_at")), 1)
            self.parties.append(("GitHub", cap))
            self.latest["GitHub advisory"] = _at(row.get("updated_at"))
            facts = [("party", "Published by", "GitHub"), ("reviewed", "Reviewed by GitHub", str(row.get("github_reviewed_at") or "not recorded")), ("updated", "Last changed", str(row.get("updated_at") or ""))]
            for c in row.get("credits") or []:
                name, kind = str((c.get("user") or {}).get("login") or ""), str(c.get("type") or "")
                facts.append(("credit", f"Credit, {kind}" if kind else "Credit", name))
                if kind == "tool":
                    self.program(name, "credit in the GitHub advisory", cap)
            self.step(src, "start", _at(row["published_at"]), f"GitHub published {row['ghsa_id']}" + ("" if row.get("github_reviewed_at") else ", without a review of its own"),
                      "GitHub keeps its own copy, with its own dates and credits.", facts)
        year, number = self.cve.split("-")[1:]
        path = f"cves/{year}/{number[:-3] or '0'}xxx/{self.cve}.json"
        cap, rows = self.get("the CVE list on GitHub", "api.github.com", "/repos/CVEProject/cvelistV5/commits", [("path", path), ("per_page", 30)])
        rows = [r for r in rows or [] if isinstance(r, dict) and D._commit(r)] if isinstance(rows, list) else []
        if rows:
            src = self.source("CVE list on GitHub", cap, f"https://github.com/CVEProject/cvelistV5/commits/main/{path}", _at(D._commit(rows[0])[1]), len(rows))
            by = Counter(str(((r.get("commit") or {}).get("author") or {}).get("name") or "unknown") for r in rows)
            for r in rows:
                if found := in_commit(r):
                    self.agents.append((*found, cap))
            first, last = _at(D._commit(rows[-1])[1]), _at(D._commit(rows[0])[1])
            self.step(src, "action", last, f"The CVE list on GitHub holds {'at least ' if len(rows) == 30 else ''}{_count(len(rows), 'version')} of this record", f"The oldest one read is of {first[:10]}. Each version can be compared with the next.",
                      [("writer", "Written by the account", f"{name}: {n}") for name, n in by.most_common(5)] + [("version", D._commit(r)[1][:10], str((r.get("commit") or {}).get("message") or "").split("\n", 1)[0][:160]) for r in rows[:10]], place="Version history")

    # ------------------------------------------------------------ other publishers
    def vendors(self):
        routes = {r[0]: r for r in X.plans(self.cve, [])}
        ubuntu_seen = False
        for channel in (*VENDORS, "ubuntu-osv"):
            if channel == "ubuntu-osv" and (ubuntu_seen or self.fetcher.requests >= self.fetcher.max_requests):
                continue
            _, host, path, params = routes[channel]
            name = X.PUBLISHERS[channel]
            cap, doc = self.get(name, host, path, params, accept={"application/json", "text/plain"})
            if doc is None:
                continue
            try:
                got = X.extract(channel, self.cve, cap.body)
            except (ValueError, KeyError, TypeError, AttributeError):
                got = None
            published, changed = (_at(got[1]), _at(got[2])) if got else (None, None)
            if not (published or changed):
                self.missed.append(name)
                continue
            if channel == "ubuntu":
                ubuntu_seen = True
            src = self.source(f"{name} record", cap, PAGES[channel].format(self.cve) if channel in PAGES else cap.url, changed or published, 1)
            self.parties.append(("Ubuntu" if channel == "ubuntu-osv" else name, cap))
            facts = [("party", "Published by", name), ("published", "Published", (published or "not stated")[:10]), ("changed", "Last changed", changed[:10] if changed and changed != published else "not stated")]
            if changed and changed != published:
                self.latest[name] = changed
            tracking = ((doc.get("document") or {}).get("tracking") or {}) if isinstance(doc, dict) else {}
            engine = (tracking.get("generator") or {}).get("engine") or {}
            engine = " ".join(str(engine.get(k)) for k in ("name", "version") if engine.get(k)) if isinstance(engine, dict) else str(engine)
            if engine:
                self.program(engine, f"record of {name}", cap)
                facts.append(("program", "Program", engine))
            if isinstance(doc, dict) and doc.get("assigner"):
                facts.append(("assigner", "Assigner", str(doc["assigner"])[:200]))
            for r in (tracking.get("revision_history") or [])[-10:]:
                facts.append(("revision", f"Version {r.get('number')}", f"{str(r.get('date'))[:10]}: {clean(str(r.get('summary') or ''), 200)}"))
            self.step(src, "start", published or changed, f"{name} published its own record" + (f", with {engine}" if engine else ""), "Alternate Canonical OSV record (CC BY-SA 4.0); the Ubuntu web API did not yield a usable record. Not independent corroboration." if channel == "ubuntu-osv" else "A separate copy. Its dates are those of the publisher.", facts)

    # ------------------------------------------------------------ together
    def overview(self):
        # Each summary fact points at the reply that holds it; the first reply that names a party counts.
        parties = {name: cap for name, cap in reversed(self.parties)}
        parties = {name: parties[name] for name in dict.fromkeys(n for n, _ in self.parties)}
        programs, agents = dict(self.programs), {(name, why): cap for name, why, cap in [*self.agents, *self.follow.agents]}
        chains = self.follow.facts()
        first, hidden = self.steps[0], sum(1 for s in self.steps if s["state"] == "inferred")
        self.lead = self.step(self.origin[first["id"]], "start", first["at"], _and([x for x in (_count(len(parties), "party"), _count(len(programs), "program") if programs else "", _count(hidden, "likely automatic run") if hidden else "") if x]) + f" left a trace in {self.cve}" + (f". {self.assigner} marks it as exploited" if self.mark else "") + (f", and {_many([a for a, _ in agents], 3)} {'is' if len({a for a, _ in agents}) == 1 else 'are'} named" if agents else ""),
                              "Read together from all sources of this trace; each line comes from the source that holds it." + ("" if programs else " No program gives its name.") + ("" if agents else " No agent is named."),
                              [*((*row, self.follow.chains[i][1][0][2]) for i, row in enumerate(chains)), *(("agent", "Agent", f"{name}: {why}", cap) for (name, why), cap in agents.items()), *(("program", "Program", name, cap) for name, cap in programs.items()),
                               *(("party", "Party", name, cap) for name, cap in parties.items()), *(("work", "Kind of work in NVD", f"{kind}: {n}", self.nvd) for kind, n in self.work.most_common())], place="All sources together")
        self.steps.insert(0, self.steps.pop())
        credited = list(dict.fromkeys(name for name, _, _ in self.agents))
        if credited:
            self.ask(self.lead, "origin", f"What did {_and(credited)} do for {self.cve}?", "A credit or a commit names it. That shows who was involved according to the source, not which step was the work of the agent and which that of a person.",
                     "Ask the party that gives the credit which part was done by the agent, and who checked it.", {"agent"})
        if not agents:
            self.ask(self.lead, "origin", f"Which part of {self.cve} did an agent write or change?", f"No agent is named in the {len(self.t.inputs)} sources read. {len(programs) or 'No'} {'program gives' if len(programs) == 1 else 'programs give'} its name, so for the rest the origin stays open.",
                     "Ask the party that made the change, and let a record name the program or agent that wrote it.", {"program", "party"})

    def unmarked(self):
        """The mark that somebody who reads NVD does not see. It goes before every other question: it is about attacks."""
        if self.mark and self.taken:
            self.t.paired.insert(0, (self.taken["id"], "scope", f"Do the tools that you use see that {self.assigner} marks {self.cve} as exploited?", "The mark stands in the CVE record. NVD's history of this record does not mention it, so who only reads NVD can miss it.",
                                     "Look up this CVE in your scanner or list, and compare it with the record at the CVE Program.", [f["observation"] for s in (self.mark, self.taken) for f in s["facts"]][:100]))

    def behind(self):
        """Copies whose last change is older than the last change of the source they copy from."""
        newest = self.latest.pop("cna", None)
        late = [(name, at) for name, at in self.latest.items() if newest and at and at[:10] < newest[:10]]
        if late:
            self.ask(self.lead, "scope", f"Did {_and([n if n != 'GitHub advisory' else 'the GitHub advisory' for n, _ in late])} take in the change that {self.assigner} made on {newest[:10]}?",
                     f"{'Its' if len(late) == 1 else 'Their'} last change is older: {'; '.join(f'{n} {at[:10]}' for n, at in late)}. The change can be small or already known there.",
                     "Compare the records field by field with a search for this CVE.", {"party"})
