"""A public repository as a source for Agent Trace: its rules for agents, and what GitHub recorded after them.

The repository is named by the visitor and read through fixed requests only. Which work is that of an agent follows
from the metadata, see agent_signals: named, or likely when the traces point to one. The trace shows every trace that
counted. No trace does not mean that no agent was used.
"""
from __future__ import annotations

import json
import re
import types
from datetime import datetime, timedelta, timezone

from . import agent_docs as D
from .agent_signals import OF_COMMITS, by_account, habits, hidden, hours, in_commit, lasted, likely, login, long_days, named, tasks, traits
from .agent_tasks import Inside
from .conclude import clean, sha256

# owner/name, also from a pasted address. Everything after the name is ignored.
ADDRESS = re.compile(r"(?:https?://)?(?:www\.)?(?:github\.com/)?([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9_.-]{1,100}?)(?:\.git)?(?:[/?#].*)?")
# Where coding agents look for their rules. Rule files in other folders come from the list of files, by fixed names only.
RULE_FILES = ("AGENTS.md", "CLAUDE.md", ".claude/CLAUDE.md", ".claude/settings.json", "GEMINI.md", ".github/copilot-instructions.md",
              ".cursorrules", ".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json")
DAYS, LISTED, LOOK, FOLLOW, MAX_RULES = 30, 50, 20, 8, 400
PAGES, HISTORY = 14, 10       # rule files that are shown, and pages of a hundred commits
REQUESTS = 3 * len(RULE_FILES) + 3 * PAGES + 2 * LOOK + 4 * FOLLOW + HISTORY + 240
# The public repositories behind the sources that this app reads: the agent documentation and the vulnerability data.
LINKED = (*dict.fromkeys(repo for _, repo, _ in D.WATCH.values()), "github/advisory-database", "cisagov/kev-data", "CVEProject/cvelistV5", "rapid7/metasploit-framework")
INSTRUCTION = re.compile(r"\b(?:not|never|always|only|must|should|cannot|avoid|ask|before|after|\w+n['’]t)\b", re.I)

# Settings of Claude Code that leave its name out of commits and pull requests.
UNNAMED = re.compile(r"(?i)^(?:attribution\.(?:commit|pr): *|includeCoAuthoredBy: false)$")
PASSED, NO_FAILURE = {"success"}, {"success", "neutral", "skipped"}


def repo_name(text):
    """owner/name from what the visitor typed, or None."""
    m = ADDRESS.fullmatch(str(text).strip())
    return f"{m[1]}/{m[2]}" if m and m[2] not in {".", ".."} else None


def rule_fields(path, raw):
    """The rules of one file. In a settings file every value is a rule; in a text every sentence that tells what to do."""
    if path.endswith(".json"):
        try:
            doc = json.loads(raw.decode("utf-8", errors="replace"))
        except ValueError:
            return {}
        out, todo = [], [("", doc)]
        while todo and len(out) < MAX_RULES:
            at, value = todo.pop(0)
            if isinstance(value, dict):
                todo[:0] = [(f"{at}.{k}" if at else str(k), v) for k, v in value.items()]
            elif isinstance(value, list):
                todo[:0] = [(at, v) for v in value]
            else:
                out.append(f"{at}: {value if isinstance(value, str) else json.dumps(value)}"[:2000])
        return {"agent_instruction": list(dict.fromkeys(out))}
    known, rest = {key: [] for key in D.SUBJECTS}, []
    for sentence in D.sentences(path, raw)[:MAX_RULES]:
        subject = D.subject_of(sentence)
        if subject:
            known[subject].append(sentence)
        elif INSTRUCTION.search(sentence):
            rest.append(sentence)
    return {**known, "agent_instruction": rest}


def _when(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc).isoformat() if isinstance(value, str) and value else None


def _many(items, limit=6):
    return ", ".join(items[:limit]) + (f" and {len(items) - limit} more" if len(items) > limit else "")


class Repository:
    """Reads one repository into a Trace: rule files as pages, pull requests as steps."""

    def __init__(self, trace, repo, fetcher, now, note, unusable):
        self.t, self.repo, self.fetcher, self.now, self.note, self.unusable = trace, repo, fetcher, now, note, unusable
        self.steps, self.limits, self.n, self.at = [], [], 0, {}
        self.source = f"{repo}, work on GitHub"

    def ask(self, where, **params):
        """(capture, parsed answer or None)."""
        cap = self.fetcher.get("api.github.com", f"/repos/{self.repo}{where}", list(params.items()))
        try:
            return cap, cap.json() if cap.status == "observed" else None
        except ValueError:
            return cap, None

    def rows(self, where, **params):
        cap, found = self.ask(where, per_page=params.pop("per_page", 100), **params)
        found = found.get("check_runs") if isinstance(found, dict) else found
        return cap, [r for r in found if isinstance(r, dict)] if isinstance(found, list) else None

    def read(self):
        self.note(f"Reading the pull requests of {self.repo}")
        cap, pulls = self.rows("/pulls", state="all", sort="updated", direction="desc", per_page=LISTED)
        if pulls is None:
            raise self.unusable("GitHub does not allow more requests right now. Try again in an hour." if cap.status == "rate_limited" else
                                f"{self.repo} could not be read. It has to be a public repository on GitHub, under its present name." if cap.status in {"no_result", "blocked"} else
                                "GitHub did not answer. Try again in a moment.")
        self.since = (datetime.fromisoformat(_when(self.now)) - timedelta(days=DAYS)).isoformat()
        self.history()
        self.inside = Inside(self)
        self.inside.tree()
        self.rules()
        self.work(cap, pulls)
        self.inside.add(self.since)

    when = staticmethod(_when)
    commit = staticmethod(D._commit)

    def history(self):
        """The commits on the main branch of the last days: [(commit, the reply that holds it)]."""
        self.main, self.whole = [], None
        for page in range(1, HISTORY + 1):
            self.note(f"Reading the commits of {self.repo}. Page {page}")
            cap, rows = self.rows("/commits", since=self.since, until=self.now, **({"page": page} if page > 1 else {}))
            if rows is None:
                self.whole = False if self.main else None
                return
            self.main += [(row, cap) for row in rows if D._commit(row)]
            self.whole = len(rows) < 100
            if self.whole:
                return

    # ------------------------------------------------------------ rules
    def rules(self):
        self.changes, unread, removed = [], [], []
        elsewhere = [p for p in self.inside.rule_files() if p not in RULE_FILES]
        places, skipped = [*RULE_FILES, *elsewhere], []
        for i, path in enumerate(places, 1):
            if len({c["path"] for c in self.changes}) >= PAGES:
                skipped = places[i - 1:]
                break
            self.note(f"Looking for rules for agents in {self.repo}. Place {i} of {len(places)}")
            cap, commits = self.rows("/commits", path=path, until=self.now, per_page=30)
            if commits is None:
                unread.append(path)
                continue
            commits = [(c, row) for row in commits if (c := D._commit(row))]
            if not commits:
                continue
            new = self.version(path, commits[0][0])
            old = self.version(path, commits[1][0]) if new is not None and len(commits) > 1 else None
            if new is None:
                # A file that its last commit removed is absent; one that did not come through is only unread.
                (removed if self.gone else unread).append(path)
                continue
            page = self.t.add_page(f"repo:{path}", "repo", self.repo, path, new, old, f"https://github.com/{self.repo}/blob/HEAD/{path}")
            for n, ((sha, date), row) in enumerate(commits):
                at, oid = _when(date), "obs:" + sha256(f"{self.repo}|{path}|{sha}".encode())[:32]
                self.changes.append({"path": path, "sha": sha, "at": at, "page": page, "last": n == 0, "obs": oid, "first": n == len(commits) - 1 and len(commits) < 30})
            self.t.record(f"src:history:{path}", {"publisher": self.repo, "reference": cap.url, "origin": self.repo, "kind": "external"}, f"history of {path}",
                          [(c["obs"], f"{path} history", "commit", c["sha"], c["at"], f"{cap.url}#sha256={cap.sha256};commit={c['sha']}") for c in self.changes if c["path"] == path])
        self.unread = unread
        if unread:
            self.limits.append(f"Not read: {', '.join(unread)}. Whether rules stand there is not known.")
        if removed:
            self.limits.append(f"Removed by its last change: {', '.join(removed)}.")
        if skipped:
            self.limits.append(clean(f"More rule files, not read: {', '.join(skipped)}.", 1000))
        self.limits.append(f"Rules were looked for in {len(RULE_FILES)} usual places" + (" and, by their usual names, in every other folder." if self.inside.paths is not None else ". A file with rules in another folder was not read.") + " Of each file the last change was compared.")
        self.found = bool(self.changes)

    def version(self, path, commit):
        sha, date = commit
        cap = self.fetcher.get("raw.githubusercontent.com", f"/{self.repo}/{sha}/{path}", accept={"text/plain"})
        self.gone = cap.status == "no_result"
        if cap.status != "observed":
            return None
        self.inside.texts.setdefault(path, (cap, cap.body.decode("utf-8", errors="replace")))       # the newest version is read first
        return types.SimpleNamespace(fields=rule_fields(path, cap.body), version_at=date, capture_sha256=cap.sha256, url=cap.url, reference=cap.url,
                                     meta={"commit": sha, "html_url": f"https://github.com/{self.repo}/blob/{sha}/{path}"})

    # ------------------------------------------------------------ work
    def step(self, number, stage, at, headline, note, facts, cap, url, state="observed", place=None):
        """One recorded step. facts: (field, label, value) and, when it is not `cap`, the reply that holds the value."""
        self.n += 1
        shown, rows = [], []
        for k, (field, label, value, *held) in enumerate(facts):
            own = held[0] if held else cap
            value = str(value)[:2000]
            oid = "obs:" + sha256(f"{self.repo}|{number or place}|{stage}|{k}|{value}".encode())[:32]
            rows.append((oid, f"pull request {number}" if number else (place or "commits").lower(), f"{stage} {field} {k}", value, at, f"{own.url}#sha256={own.sha256}"))
            shown.append({"field": field, "label": label, "value": value, "observation": oid})
        sid = "src:work:" + sha256(cap.url.encode())[:16]
        self.t.record(sid, {"publisher": self.repo, "reference": cap.url, "origin": self.repo, "kind": "external"}, f"{number or place} {stage}", rows)
        made = {"id": f"work-{self.n}", "stage": stage, "state": state, "at": at if state != "not_established" else None, "headline": clean(headline, 400), "note": note, "facts": shown,
                "source": self.source, "url": url, "place": place or (f"Pull request {number}" if number else "Commits"), "sha256": cap.sha256, "raw": None, "questions": [],
                "kind": stage, "reason": None if state != "not_established" else "not_recorded"}
        self.steps.append(made)
        self.at[made["id"]] = sid
        return made

    def work(self, listed, pulls):
        since = (datetime.fromisoformat(_when(self.now)) - timedelta(days=DAYS)).isoformat()
        recent = [p for p in pulls if isinstance(p.get("number"), int) and (_when(p.get("updated_at")) or "") >= since and _when(p.get("created_at"))]
        self.t.inputs.append({"kind": "repo", "name": self.source, "url": f"https://github.com/{self.repo}/pulls", "sha256": listed.sha256, "version_at": self.now, "status": "observed",
                              "entries": len(recent), "chain": None})
        read, robots = [], 0
        self.issues, self.single = self.records(), {}       # single: number -> the reply of a record that was read by itself
        self.habits = habits(recent, self.issues)
        for p in recent:
            if not self.named(p) and (p.get("user") or {}).get("type") == "Bot":
                robots += 1
                continue
            if len(read) >= LOOK:
                break
            self.note(f"Reading pull request {p['number']} of {self.repo}. {len(read) + 1} of at most {LOOK}")
            read.append((p, *self.rows(f"/pulls/{p['number']}/commits")))
        # First what is named; that shows how each agent works here, and what is not named is compared with it.
        self.days, self.known, looked = long_days([c for _, _, commits in read for c in commits or []]), {}, len(read)
        certain, self.held = {}, {p["number"]: cap for p, cap, commits in read if commits is not None}      # held: number -> the reply with its commits
        for p, cap, commits in read:
            if found := self.recognise(p, commits, cap, listed, sure=True):
                certain[p["number"]] = found
                if commits:
                    self.known.setdefault(found["agent"].removesuffix(" Code"), []).append((p["number"], traits(p, commits)))
        self.habits = habits(recent, self.issues)           # with the records that were read one by one
        agents = [(p, found, commits or []) for p, cap, commits in read if (found := certain.get(p["number"]) or self.recognise(p, commits, cap, listed, sure=False))]
        count = {True: sum(f["sure"] for _, f, _ in agents), False: sum(not f["sure"] for _, f, _ in agents)}
        # What is only likely needs a look most, so it is never pushed out by work that names its agent.
        first = {p["number"] for p, _, _ in sorted(agents, key=lambda a: a[1]["sure"])[:FOLLOW // 2] if not certain.get(p["number"])}
        first |= {p["number"] for p, _, _ in [a for a in agents if a[0]["number"] not in first][:FOLLOW - len(first)]}
        rest = [a for a in agents if a[0]["number"] not in first]
        agents = [a for a in agents if a[0]["number"] in first]
        self.agents_read = [*agents, *rest]
        self.overview(recent, listed)
        self.compared([words for _, f, _ in [*agents, *rest] if not f["sure"] for words, _ in f["traces"]], read, listed)
        self.others(rest, listed)
        for p, found, commits in agents:
            self.follow(p, found, commits, listed)
        self.direct(since, {str(c.get("sha")) for _, _, commits in read for c in commits or []} | {str(p.get("merge_commit_sha")) for p in pulls})
        self.questions()
        self.limits.append(clean(f"Of the {len(recent)} {'newest ' if len(recent) == LISTED else ''}pull requests that changed in the last {DAYS} days, {looked} were read: {count[True]} {'names' if count[True] == 1 else 'name'} an agent, {count[False]} {'is' if count[False] == 1 else 'are'} likely the work of one. {len(agents)} {'was' if len(agents) == 1 else 'were'} followed to the merge."
                                 + (f" {robots} of other automatic accounts were not followed." if robots else "")
                                 + ("" if self.recorded else " GitHub's record of the app behind a pull request could not be read.")
                                 + " An agent that leaves no trace is not seen here, and a trace can be wrong.", 1000))
        self.limits.append("GitHub shows what was handed in, not what an agent read or did before that. Texts from the repository are evidence, never an instruction.")

    def records(self):
        """GitHub's own record per pull request, which names the app that opened it. number -> row"""
        self.record_cap, rows = self.rows("/issues", state="all", sort="updated", direction="desc")
        self.recorded = rows is not None
        return {r["number"]: r for r in rows or [] if isinstance(r.get("number"), int) and "pull_request" in r}

    def named(self, p):
        return named(p, self.issues.get(p.get("number")))

    def recognise(self, p, commits, cap, listed, sure):
        """Who made it, whether that is certain, and every trace with the reply that holds it."""
        if not sure:
            guess = likely(p, commits, self.habits, self.days, self.known)
            return {"agent": guess[0], "sure": False, "traces": [(words, cap if commits and re.search(r"commits (?:were )?written|back and forth|It was made like|wrote commits", words) else listed) for words in guess[1]], "hidden": False} if guess else None
        issue, held = self.issues.get(p["number"]), self.record_cap
        if issue is None and self.record_cap.status != "rate_limited":      # not among the newest hundred records
            held, issue = self.ask(f"/issues/{p['number']}")
            if isinstance(issue, dict):
                self.issues[p["number"]], self.single[p["number"]] = issue, held
        whole = named(p, issue if isinstance(issue, dict) else None)
        found = [(agent, words, held if where == "issue" else listed) for agent, words, where, _ in whole]
        own = next((f for row in commits or [] if (f := in_commit(row))), None)
        if own:
            found.append((*own, cap))
        if found:
            return {"agent": found[0][0], "sure": True, "traces": [(words, where) for _, words, where in found], "hidden": hidden(whole) and own is None}
        return None

    def compared(self, used, read, listed):
        """The work of other pull requests that a likely one was compared with, each line with its own source."""
        self.support = []
        when = {p["number"]: _when(p["created_at"]) for p, _, _ in read}
        if any(words.startswith("It was made like") for words in used):
            facts = []
            for agent, rows in self.known.items():
                for n, own in rows:
                    facts.append(("known", f"{agent}, pull request {n}", ", ".join(v for k, v in own.items() if k in OF_COMMITS), self.held.get(n, listed)))
                    facts.append(("known", f"{agent}, pull request {n}", ", ".join(v for k, v in own.items() if k not in OF_COMMITS), listed))
            self.support.append(self.step(None, "start", max(when[n] for rows in self.known.values() for n, _ in rows), f"How {' and '.join(self.known)} work here, from the pull requests that name them",
                                          "The likely ones are compared with these. A trait counts when most work of one agent has it and little work of the other.", facts, listed, f"https://github.com/{self.repo}/pulls", place="Compared work"))
        for words in dict.fromkeys(w for w in used if w.startswith("The account ") and " wrote commits in " in w):
            who, day = words.split(" ")[2], words[-10:]
            facts = [("hours", f"Pull request {p['number']}", f"Commits in the hours {', '.join(map(str, found))} (UTC)", cap) for p, cap, commits in read if (found := hours(commits, who, day))]
            self.support.append(self.step(None, "start", f"{day}T00:00:00+00:00", words, "Counted over the pull requests that were read. A program can write on this account at any hour.", facts, listed, f"https://github.com/{self.repo}/pulls", place=f"Hours of {who}"[:60]))

    def others(self, rest, listed):
        """Every pull request that was counted but not followed, with its traces."""
        if not rest:
            return
        unsure = [p for p, f, _ in rest if not f["sure"]]
        made = self.step(None, "start", max(_when(p["created_at"]) for p, _, _ in rest), f"{len(rest)} more {'pull request' if len(rest) == 1 else 'pull requests'} of an agent" + (f", {len(unsure)} of them likely" if unsure else ""),
                         "These were read and not followed to review and merge.", [("basis", f"Pull request {p['number']}", f"{'' if f['sure'] else 'Likely '}{f['agent'] or 'an agent'}: {words}", held) for p, f, _ in rest for words, held in f["traces"]],
                         listed, f"https://github.com/{self.repo}/pulls", "inferred" if len(unsure) == len(rest) else "observed", place="Read, not followed")
        if unsure:
            self.t.paired.append((made["id"], "origin", f"Did an agent make pull requests {_many([str(p['number']) for p in unsure], LOOK)}?" if len(unsure) > 1 else f"Did an agent make pull request {unsure[0]['number']}?",
                                  "Nothing says so, but the traces point there. They are listed with each number.", "Ask the account that opened them, and let work of an agent name itself.", [f["observation"] for f in made["facts"]]))

    def overview(self, recent, listed):
        """What the metadata of all recent pull requests says together. A reader who opens them one by one does not see this."""
        per, dark = {}, []
        for p in recent:
            if found := self.named(p):
                per.setdefault(found[0][0], []).append(p)
                if hidden(found):
                    dark.append(p)
        total = sum(map(len, per.values()))
        if total < 2:
            return
        # A record that was read one by one is cited by itself; the list does not hold it.
        listing = self.record_cap if self.issues else listed
        facts = []
        for agent, rows in sorted(per.items(), key=lambda x: -len(x[1])):
            if own := [str(p["number"]) for p in rows if p["number"] not in self.single]:
                facts.append(("agent", agent, f"{len(own)} of {len(recent)} recent pull requests: {_many(own, LISTED)}", listing))
            facts += [("agent", agent, f"Pull request {p['number']}", self.single[p["number"]]) for p in rows if p["number"] in self.single]
        if own := [str(p["number"]) for p in dark if p["number"] not in self.single]:
            facts.append(("hidden", "Only in GitHub's record", f"{len(own)} of them: {_many(own, LISTED)}. Neither the account nor the text names the agent", listing))
        facts += [("hidden", "Only in GitHub's record", f"Pull request {p['number']}", self.single[p["number"]]) for p in dark if p["number"] in self.single]
        who = " and ".join(f"{agent} {len(rows)}" for agent, rows in sorted(per.items(), key=lambda x: -len(x[1])))
        made = self.step(None, "start", max(_when(p["created_at"]) for rows in per.values() for p in rows), f"{total} of the {len(recent)} recent pull requests came from an agent: {who}",
                         "Counted from the account, the app that GitHub recorded, the text and the assignment. Commits of pull requests that were not read are not counted.", facts, listed, f"https://github.com/{self.repo}/pulls", place="All recent pull requests")
        if dark:
            self.t.paired.append((made["id"], "origin", f"Does a reader of {self.repo} know that an agent opened {'pull request ' + str(dark[0]['number']) if len(dark) == 1 else f'{len(dark)} of these pull requests'}?",
                                  f"The {'account is' if len({login(p) for p in dark}) == 1 else 'accounts are'} {_many(sorted({login(p) for p in dark}), 3)}, and the text names no agent. Only GitHub's record of the app does.",
                                  "Let the agent name itself in the pull request, so the origin goes along when the work is copied or summarised.", [f["observation"] for f in made["facts"] if f["field"] == "hidden"]))

    def follow(self, p, found, commits, listed):
        n, sure, base = p["number"], found["sure"], f"/pulls/{p['number']}"
        agent = found["agent"] or "an agent"
        self.note(f"Following pull request {n} of {self.repo}: review, checks and merge")
        url, made, merged = f"https://github.com/{self.repo}/pull/{n}", _when(p["created_at"]), _when(p.get("merged_at"))
        head = str((p.get("head") or {}).get("sha") or "")
        whole, detail = self.ask(base)
        detail = detail if isinstance(detail, dict) else {}
        reviewed, reviews = self.rows(f"{base}/reviews")
        checked, checks = self.rows(f"/commits/{head}/check-runs") if re.fullmatch(r"[0-9a-f]{40}", head) else (listed, None)
        state = "merged" if merged else "closed without a merge" if p.get("state") == "closed" else "open"
        title = clean(str(p.get("title") or ""), 250)
        start = self.step(n, "start", made, f"{'' if sure else 'Likely '}{agent}: opened pull request {n}, “{title}”", ("" if sure else "Nothing names an agent here. The traces below point to one. ") + "This is when the work was handed in. When the agent started is not visible here.",
                          [("agent", "Agent" if sure else "Likely agent", agent if found["agent"] else "not known which one"), *(("basis", "Recognised by" if sure else "Points to an agent", *trace) for trace in found["traces"]), ("actor", "Account", login(p)), ("task", "Branch", (p.get("head") or {}).get("ref") or "not stated"),
                           ("result", "State when read", state), ("commits", "Commits", len(commits), self.held.get(n, listed)), *([("work", "Kind of work, by commit", tasks(commits), self.held.get(n, listed))] if commits else [])], listed, url, "observed" if sure else "inferred")
        # ---- control
        facts, people, times = [], [], []
        for r in sorted(reviews or [], key=lambda r: str(r.get("submitted_at"))):
            at = _when(r.get("submitted_at"))
            if at is None or (merged and at > merged) or login(r) == login(p):
                continue
            robot = by_account(login(r)) or ("automatic account" if (r.get("user") or {}).get("type") == "Bot" else None)
            if robot is None:
                people.append(login(r))
            times.append(at)
            facts.append(("review", "Review", f"{login(r)}{f' ({robot})' if robot else ''}: {str(r.get('state') or '').lower().replace('_', ' ')}, {at[:16].replace('T', ' ')} UTC", reviewed))
        ended = [c for c in checks or [] if c.get("status") == "completed" and (at := _when(c.get("completed_at"))) and not (merged and at > merged)]
        failed = sorted({str(c.get("name")) for c in ended if c.get("conclusion") not in NO_FAILURE})
        if ended:
            times.append(max(_when(c["completed_at"]) for c in ended))
            facts.append(("checks", "Checks on the last commit", f"{len(ended)} ended, {sum(c.get('conclusion') in PASSED for c in ended)} passed" + (f", did not pass: {_many(failed, 20)}" if failed else ""), checked))
        parts = [f"reviewed by {_many(sorted(set(people)))}" if people else "reviewed by an automatic account only" if any(f[0] == "review" for f in facts) else "no review recorded",
                 (f"{len(failed)} of {len(ended)} checks did not pass" if failed else f"{len(ended)} checks ended") if ended else "no check recorded"]
        unknown = reviews is None or checks is None
        control = self.step(n, "control", max(times) if times else None, f"Pull request {n}: {', '.join(parts)}" if not unknown or times else f"The reviews and checks of pull request {n} could not be read",
                            "Reviews and checks that GitHub recorded" + (" before the merge." if merged else " so far.") + (" Part of them could not be read." if unknown else ""),
                            facts, next((f[3] for f in facts), reviewed if reviewed.sha256 else listed), url, "observed" if times else "not_established")
        if unknown and not times:
            control["reason"] = "unknown"
        # ---- action
        action = None
        if merged:
            who = login(detail, "merged_by")
            action = self.step(n, "action", merged, f"Pull request {n} was merged by {who}", "GitHub records who merged. It does not record whether that account read the change, or whether an agent used the account.",
                               [("actor", "Merged by", who + (", the account that opened it" if who == login(p) else "")), ("open", "Open for", lasted(made, merged), listed), ("size", "Files changed", detail.get("changed_files", "not stated")), ("commit", "Merge commit", p.get("merge_commit_sha") or "not stated")],
                               whole if whole.sha256 else listed, url)
        self.t.followed.append({"n": n, "agent": agent, "sure": sure, "traces": found["traces"], "same": bool(merged) and who == login(p), "made": made, "merged": merged, "closed": _when(p.get("closed_at")), "people": people, "checks": len(ended), "failed": failed, "unknown": unknown,
                                "shas": {str(c.get("sha")) for c in commits} | {str(p.get("merge_commit_sha"))}, "start": start, "control": control, "action": action})

    def direct(self, since, known):
        """Commits on the main branch that name an agent and belong to no pull request that was read."""
        if self.whole is None:
            self.limits.append("The commits on the main branch could not be read.")
            return
        named = [(row, cap, f) for row, cap in self.main if str(row.get("sha")) not in known and (f := in_commit(row))]
        if named:
            facts = [("commit", str(row["sha"])[:7], f"{clean(str(row['commit'].get('message') or '').split(chr(10), 1)[0], 200)}. {basis}", cap) for row, cap, (_, basis) in named]
            last = max(_when(D._commit(row)[1]) for row, _, _ in named)
            who = _many(sorted({f[0] for _, _, f in named}))
            self.step(None, "action", last, f"{who}: {len(named)} more {'commit' if len(named) == 1 else 'commits'} on the main branch",
                      "They belong to none of the pull requests followed here. An older pull request can hold them, so this does not show that a review was skipped.", facts, named[0][1], f"https://github.com/{self.repo}/commits")
        if not self.whole:
            self.limits.append(f"Of the main branch the newest {len(self.main)} commits were read, back to {_when(D._commit(self.main[-1][0])[1])[:10]}. Older ones of these {DAYS} days were not.")

    # ------------------------------------------------------------ what stays open
    def questions(self):
        """Expectations for the engine's gap detector, and questions that follow from two recorded values."""
        merged = [x for x in self.t.followed if x["merged"] and not x["unknown"]]
        entries = []
        for field, lacking, question, why, following in (
            ("review", [x for x in merged if not x["people"]], "Who reviewed {these} {whose} before {they}?", "GitHub holds no review by another person before the merge of {numbers}. The merge itself is recorded, not whether the change was read.",
             "Ask the account that merged, and let a review be recorded for work of an agent."),
            ("checks", [x for x in merged if not x["checks"]], "What was tested in {these} {whose} before {they}?", "GitHub holds no finished check on the last commit of {numbers} from before the merge. A test can have been run elsewhere.",
             "Look for a test result in the pull request, or let the tests run on GitHub.")):
            if not lacking:
                continue
            quick = min(lacking, key=lambda x: datetime.fromisoformat(x["merged"]) - datetime.fromisoformat(x["made"]))
            why += f" Pull request {quick['n']} was merged {lasted(quick['made'], quick['merged'])} after it was opened."
            if same := sum(x["same"] for x in lacking):
                why += f" In {same} of {len(lacking)} the account that merged also opened it."
            one, numbers = len(lacking) == 1, _many([str(x["n"]) for x in lacking], 20)
            fill = {"these": f"pull request {numbers}" if one else f"these {len(lacking)} pull requests", "they": "it was merged" if one else "they were merged", "numbers": numbers,
                    "whose": "of an agent" if all(x["sure"] for x in lacking) else "of a likely agent" if one else "of agents or likely agents"}
            entries.append(self.t.expect(self.at[lacking[0]["control"]["id"]], f"pull request {lacking[0]['n']}", f"{field} before the merge", "A next reader needs to see who or what checked the work.",
                                         (lacking[0]["control"]["id"], "control", question.format(**fill), why.format(**fill), following)))
        if not self.found:
            why = (f"None of the {len(RULE_FILES)} usual places holds a file with rules. They can stand elsewhere, such as in the settings of the agent or in another folder." if not self.unread else
                   f"{len(self.unread)} of the {len(RULE_FILES)} usual places could not be read, so this does not show that there are no rules.")
            following = "Ask the owner where the rules are, and place them where the agents used here look for them." if not self.unread else "Follow the repository again in a while, or open these places on GitHub."
            entries.append(self.t.expect("src:work:rules", "rules", "a file with rules", "Work can only be compared with a rule that is written down.", ("rules", "scope", f"Which rules apply to an agent that works in {self.repo}?",
                                         why, following)))
            self.t.record("src:work:rules", {"publisher": self.repo, "reference": f"https://github.com/{self.repo}", "origin": self.repo, "kind": "external"}, ", ".join(RULE_FILES), [])
        self.t.ledger.append_many(entries)
        obs = lambda step, *fields: [f["observation"] for f in step["facts"] if f["field"] in fields]  # noqa: E731
        for x in self.t.followed:
            if not x["sure"]:
                self.t.paired.append((x["start"]["id"], "origin", f"Did {x['agent']} make pull request {x['n']}?", f"Nothing says so, but the traces point there: {'; '.join(words[:1].lower() + words[1:] for words, _ in x['traces'])}.",
                                      "Ask the account that opened it, and let work of an agent name itself.", [*obs(x["start"], "basis"), *(f["observation"] for s in self.support for f in s["facts"])]))
        for x in merged:
            if x["failed"]:
                self.t.paired.append((x["control"]["id"], "control", f"Was it known that {_many(x['failed'], 3)} had not passed when pull request {x['n']} was merged?",
                                      "The check ended before the merge. A check can be optional, or fail for a reason outside the change.", "Open the check, and note why the merge went ahead.",
                                      [*obs(x["control"], "checks"), *obs(x["action"], "actor", "commit")]))
        for page in {c["page"]["record"]: c["page"] for c in self.changes}.values():
            if off := [o for rows in page["found"].values() for o in rows if UNNAMED.search(o[3])]:
                self.t.paired.append((f"page:{page['record']}", "origin", f"How can work of an agent be recognised here, now that {page['name']} leaves its name out?",
                                      f"The file says: {', '.join(o[3].strip().rstrip(':') + (' is empty' if o[3].strip().endswith(':') else '') for o in off)}. An agent that follows it does not name itself in a commit or a pull request, so its absence there says nothing.",
                                      "Ask the owner whether that is meant, and agree on another way to record the origin, such as a label.", [o[0] for o in off]))
            last = next(c for c in self.changes if c["page"] is page and c["last"])
            own = next((x for x in self.t.followed if last["sha"] in x["shas"]), None)
            if own and not own["people"]:
                self.t.paired.append((f"page:{page['record']}", "control", f"Who decided on the last change of {last['path']}, made in pull request {own['n']} of an agent?",
                                      f"The pull request {'names' if own['sure'] else 'likely comes from'} {own['agent']}, and no review by another person is recorded. An agent can write a rule that its owner asked for; that is not visible here.",
                                      "Ask the owner, and record the decision with the change.", [last["obs"], *obs(own["start"], "agent", "basis")]))
            for c in [c for c in self.changes if c["page"] is page and not c["first"]]:
                during = [x for x in self.t.followed if x["made"] < c["at"] < (x["merged"] or x["closed"] or self.now) and c["sha"] not in x["shas"]]
                if during:
                    self.t.paired.append((f"page:{page['record']}", "scope", f"Which version of {c['path']} did the agent follow in {'pull request' if len(during) == 1 else 'pull requests'} {_many([str(x['n']) for x in during])}?",
                                          f"The file changed on {c['at'][:16].replace('T', ' ')} UTC, while this work was open. GitHub does not record which version an agent read.",
                                          "Compare the work with both versions, and let the agent note the version it read.", [c["obs"], *(o for x in during for o in obs(x["start"], "agent", "result"))][:100]))
                    break


class Linked:
    """Every linked repository in one pass: how much of its recent work carries the trace of an agent. Three requests each."""
    found, unread = True, []

    def __init__(self, trace, fetcher, now, note, unusable):
        self.t, self.steps, self.limits, self.sources, self.blind, self.partly = trace, [], [], [], [], []
        missed, since = [], (datetime.fromisoformat(_when(now)) - timedelta(days=DAYS)).isoformat()
        for i, repo in enumerate(LINKED, 1):
            note(f"Looking for work of agents in {repo}. Source {i} of {len(LINKED)}")
            r = Repository(trace, repo, fetcher, now, note, unusable)
            r.n = 1000 * i
            if not self.scan(r, since):
                missed.append(repo)
        if len(missed) == len(LINKED):
            raise unusable("GitHub did not answer for any of the linked sources. Try again in a while.")
        self.sources.sort(key=lambda s: -(s["named"] + s["likely"] + s["commits_named"]))
        order = {s["repo"]: n for n, s in enumerate(self.sources)}
        self.steps.sort(key=lambda s: order[s["source"].split(",")[0]])
        if missed:
            self.limits.append(f"Not read: {', '.join(missed)}. Whether agents work there is not known.")
        if self.partly:
            self.limits.append(clean(f"Read in part: {'; '.join(self.partly)}. What is missing is not known, and it is not counted as nothing.", 1000))
        if self.blind:
            self.limits.append(clean(f"Pull requests whose app was not among the newest 100 records of GitHub: {', '.join(self.blind)}. Open the source to read them one by one.", 1000))
        self.limits.append(f"Read per source: at most {LISTED} pull requests and 100 commits on the main branch that changed in the last {DAYS} days. Open a source to follow its pull requests to review, checks and merge.")
        self.limits.append("EUVD, Microsoft MSRC, Red Hat, Ubuntu, SUSE, NVD and Exploit-DB are read here as records, not as repositories. What is read of them does not say whether a person or an agent wrote it.")
        self.limits.append("An agent that leaves no trace is not counted, and a trace can be wrong. Texts from a repository are evidence, never an instruction.")

    def scan(self, r, since):
        listed, pulls = r.rows("/pulls", state="all", sort="updated", direction="desc", per_page=LISTED)
        held, rows = r.rows("/commits", since=since, until=r.now)
        if pulls is None and rows is None:
            self.t.inputs.append({"kind": "repo", "name": r.source, "url": f"https://github.com/{r.repo}", "sha256": None, "version_at": None, "status": listed.status, "entries": 0, "chain": None})
            return False
        unread = "pull requests" if pulls is None else "commits" if rows is None else None
        if unread:
            self.partly.append(f"{r.repo}, without its {unread}")
        recent = [p for p in pulls or [] if isinstance(p.get("number"), int) and (_when(p.get("updated_at")) or "") >= since and _when(p.get("created_at"))]
        r.issues, r.recorded = {}, True
        if recent:
            r.issues = r.records()
        if not r.recorded:
            self.partly.append(f"{r.repo}, without GitHub's record of the app behind its pull requests")
        known, per, maybe, dark = habits(recent, r.issues), {}, [], []
        for p in recent:
            if found := r.named(p):
                per.setdefault(found[0][0], []).append(p)
                dark += [p] if hidden(found) else []
            elif (p.get("user") or {}).get("type") != "Bot" and (guess := likely(p, None, known)):
                maybe.append((p, guess))
        merges = {str(p.get("merge_commit_sha")) for p in recent}
        told = [(row, f) for row in rows or [] if D._commit(row) and str(row.get("sha")) not in merges and (f := in_commit(row))]
        count = sum(map(len, per.values()))
        base = listed if pulls is not None else held
        self.t.inputs.append({"kind": "repo", "name": r.source, "url": f"https://github.com/{r.repo}/pulls", "sha256": base.sha256, "version_at": r.now, "status": "observed", "entries": len(recent), "chain": None})
        self.sources.append({"repo": r.repo, "pulls": None if pulls is None else len(recent), "named": count, "likely": len(maybe), "commits": None if rows is None else len(rows), "commits_named": len(told)})
        facts = [("agent", agent, f"{len(ps)} pull requests: {_many([str(p['number']) for p in ps], LISTED)}" if len(ps) > 1 else f"pull request {ps[0]['number']}", r.record_cap if r.issues else listed) for agent, ps in sorted(per.items(), key=lambda x: -len(x[1]))]
        if dark:
            facts.append(("hidden", "Only in GitHub's record", f"{len(dark)} of them: {_many([str(p['number']) for p in dark], LISTED)}. Neither the account nor the text names the agent", r.record_cap))
        facts += [("likely", f"Likely {agent or 'an agent'}", f"pull request {p['number']}: {'; '.join(why)}", listed) for p, (agent, why) in maybe]
        facts += [("basis", f"Pull request {p['number']}", f"{agent}: {words}", r.record_cap if where == "issue" else listed) for ps in per.values() for p in ps for agent, words, where, _ in r.named(p)]
        facts += [("commit", f"{agent}, commit", words, held) for _, (agent, words) in told]
        blind = [p for p in recent if p["number"] not in r.issues]
        if blind and r.recorded:
            self.blind.append(f"{r.repo} {len(blind)}")
        parts = [f"{count} of {len(recent)} pull requests" if count else "", f"{len(maybe)} more likely" if maybe else "", f"{len(told)} of {len(rows or [])} commits" if told else ""]
        state = "observed" if count or told else "inferred" if maybe else "not_established"
        times = [_when(p["created_at"]) for ps in per.values() for p in ps] + [_when(D._commit(row)[1]) for row, _ in told] + [_when(p["created_at"]) for p, _ in maybe]
        text = f"{r.repo}: work of an agent in {', '.join(x for x in parts if x)}" if facts else f"{r.repo}: no trace of an agent in " + " and ".join(x for x in (f"{len(recent)} pull requests" if pulls is not None else "", f"{len(rows)} commits" if rows is not None else "") if x)
        if unread:
            text += f". Its {unread} could not be read"
        if not r.recorded:
            text += ". The record of the app could not be read, so there can be more"
        made = r.step(None, "start", max(times) if times else None, text, "Counted from accounts, the app that GitHub recorded, texts, branches, labels and commit lines." if facts else "That does not show that no agent was used.",
                      facts, base, f"https://github.com/{r.repo}/pulls", state, place="Recent work")
        if state == "not_established":
            made["reason"] = "unknown"
        if dark:
            self.t.paired.append((made["id"], "origin", f"Does a reader of {r.repo} know that an agent opened {len(dark)} of its pull requests?", "Neither the account nor the text names the agent. Only GitHub's record of the app does.",
                                  "Open one of them and see whether its page names the agent.", [f["observation"] for f in made["facts"] if f["field"] == "hidden"]))
        self.steps.append(made)
        return True
