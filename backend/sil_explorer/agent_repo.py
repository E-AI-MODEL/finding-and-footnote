"""A public repository as a source for Agent Trace: its rules for agents, and what GitHub recorded after them.

The repository is named by the visitor and read through fixed requests only. Which work is that of an agent is never
guessed from its style: an account, a line in a commit or a sentence in the pull request has to say so, and the trace
shows which. No such line does not mean that no agent was used.
"""
from __future__ import annotations

import json
import re
import types
from datetime import datetime, timedelta, timezone

from . import agent_docs as D
from .conclude import clean, sha256

# owner/name, also from a pasted address. Everything after the name is ignored.
ADDRESS = re.compile(r"(?:https?://)?(?:www\.)?(?:github\.com/)?([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9_.-]{1,100}?)(?:\.git)?(?:[/?#].*)?")
# Where coding agents look for their rules. Fixed: no path is ever taken from the repository.
RULE_FILES = ("AGENTS.md", "CLAUDE.md", ".claude/CLAUDE.md", ".claude/settings.json", "GEMINI.md", ".github/copilot-instructions.md",
              ".cursorrules", ".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json")
DAYS, LISTED, LOOK, FOLLOW, MAX_RULES = 30, 50, 20, 8, 400
REQUESTS = 3 * len(RULE_FILES) + LOOK + 3 * FOLLOW + 10
INSTRUCTION = re.compile(r"\b(?:not|never|always|only|must|should|cannot|avoid|ask|before|after|\w+n['’]t)\b", re.I)

ACCOUNTS = {"copilot": "GitHub Copilot", "copilot-swe-agent": "GitHub Copilot", "claude": "Claude", "chatgpt-codex-connector": "Codex", "codex": "Codex",
            "google-labs-jules": "Jules", "devin-ai-integration": "Devin", "cursor": "Cursor", "cursoragent": "Cursor", "lovable-dev": "Lovable",
            "gpt-engineer-app": "Lovable", "gemini-code-assist": "Gemini Code Assist", "coderabbitai": "CodeRabbit", "openhands-agent": "OpenHands"}
MAILS = {"noreply@anthropic.com": "Claude", "cursoragent@cursor.com": "Cursor", "codex@openai.com": "Codex", "noreply@openai.com": "Codex"}
CREDIT = re.compile(r"(?im)^(?:co-authored-by|assisted-by|generated-by):[ \t]*([^<\n]{0,120}?)[ \t]*<([^>\s]{3,120})>[ \t]*$")
SAYS = re.compile(r"(?i)\bgenerated (?:with|by) \[?(Claude Code|Codex|Cursor|Devin|Jules|GitHub Copilot|Lovable)\b")
BRANCH = re.compile(r"(?i)^(?:claude|codex|copilot|cursor|devin|jules|lovable|gemini)/")
# Settings of Claude Code that leave its name out of commits and pull requests.
UNNAMED = re.compile(r"(?i)^(?:attribution\.(?:commit|pr): *|includeCoAuthoredBy: false)$")
PASSED, NO_FAILURE = {"success"}, {"success", "neutral", "skipped"}


def repo_name(text):
    """owner/name from what the visitor typed, or None."""
    m = ADDRESS.fullmatch(str(text).strip())
    return f"{m[1]}/{m[2]}" if m and m[2] not in {".", ".."} else None


def by_account(login):
    return ACCOUNTS.get(re.sub(r"\[bot\]$", "", str(login or "").lower()))


def by_mail(mail):
    mail = str(mail or "").lower()
    m = re.fullmatch(r"\d+\+(.+)@users\.noreply\.github\.com", mail)
    return MAILS.get(mail) or (by_account(m[1]) if m else None)


def in_commit(row):
    """(agent, the words that say so) from one commit, or None."""
    commit = row.get("commit") or {}
    for role in ("author", "committer"):
        who = commit.get(role) or {}
        name = by_mail(who.get("email")) or by_account((row.get(role) or {}).get("login"))
        if name:
            return name, f"Commit {str(row.get('sha'))[:7]} names {role} {who.get('name') or ''} <{who.get('email') or ''}>"
    for m in CREDIT.finditer(str(commit.get("message") or "")):
        if name := by_mail(m[2]):
            return name, f"Commit {str(row.get('sha'))[:7]} says: {m[0].strip()}"
    return None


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


def _login(row, key="user"):
    return str((row.get(key) or {}).get("login") or "unknown account")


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
        self.rules()
        self.work(cap, pulls)

    # ------------------------------------------------------------ rules
    def rules(self):
        self.changes, unread, removed = [], [], []
        for i, path in enumerate(RULE_FILES, 1):
            self.note(f"Looking for rules for agents in {self.repo}. Place {i} of {len(RULE_FILES)}")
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
        self.limits.append(f"Rules were looked for in {len(RULE_FILES)} usual places. A file with rules in another folder was not read, and of each file the last change was compared.")
        self.found = bool(self.changes)

    def version(self, path, commit):
        sha, date = commit
        cap = self.fetcher.get("raw.githubusercontent.com", f"/{self.repo}/{sha}/{path}", accept={"text/plain"})
        self.gone = cap.status == "no_result"
        if cap.status != "observed":
            return None
        return types.SimpleNamespace(fields=rule_fields(path, cap.body), version_at=date, capture_sha256=cap.sha256, url=cap.url, reference=self.repo,
                                     meta={"commit": sha, "html_url": f"https://github.com/{self.repo}/blob/{sha}/{path}"})

    # ------------------------------------------------------------ work
    def step(self, number, stage, at, headline, note, facts, cap, url, state="observed"):
        """One recorded step. facts: (field, label, value) and, when it is not `cap`, the reply that holds the value."""
        self.n += 1
        shown, rows = [], []
        for k, (field, label, value, *held) in enumerate(facts):
            own = held[0] if held else cap
            value = str(value)[:2000]
            oid = "obs:" + sha256(f"{self.repo}|{number}|{stage}|{k}|{value}".encode())[:32]
            rows.append((oid, f"pull request {number}" if number else "commits", f"{stage} {field} {k}", value, at, f"{own.url}#sha256={own.sha256}"))
            shown.append({"field": field, "label": label, "value": value, "observation": oid})
        sid = "src:work:" + sha256(cap.url.encode())[:16]
        self.t.record(sid, {"publisher": self.repo, "reference": cap.url, "origin": self.repo, "kind": "external"}, f"{number} {stage}", rows)
        made = {"id": f"work-{self.n}", "stage": stage, "state": state, "at": at if state == "observed" else None, "headline": clean(headline, 400), "note": note, "facts": shown,
                "source": self.source, "url": url, "place": f"Pull request {number}" if number else "Commits", "sha256": cap.sha256, "raw": None, "questions": [],
                "kind": stage, "reason": None if state == "observed" else "not_recorded"}
        self.steps.append(made)
        self.at[made["id"]] = sid
        return made

    def work(self, listed, pulls):
        since = (datetime.fromisoformat(_when(self.now)) - timedelta(days=DAYS)).isoformat()
        recent = [p for p in pulls if isinstance(p.get("number"), int) and (_when(p.get("updated_at")) or "") >= since and _when(p.get("created_at"))]
        self.t.inputs.append({"kind": "repo", "name": self.source, "url": f"https://github.com/{self.repo}/pulls", "sha256": listed.sha256, "version_at": self.now, "status": "observed",
                              "entries": len(recent), "chain": None})
        agents, looked, hinted, robots = [], 0, [], 0
        for p in recent:
            found, commits = self.told(p), None
            if found is None and by_account(_login(p)) is None and (p.get("user") or {}).get("type") == "Bot":
                robots += 1
                continue
            if len(agents) >= FOLLOW or looked >= LOOK:
                break
            looked += 1
            self.note(f"Reading pull request {p['number']} of {self.repo}. {looked} of at most {LOOK}")
            cap, commits = self.rows(f"/pulls/{p['number']}/commits")
            found = found or next((f for row in commits or [] if (f := in_commit(row))), None)
            if found:
                agents.append((p, found, commits or [], cap if commits else listed))
            elif BRANCH.match(str((p.get("head") or {}).get("ref") or "")):
                hinted.append(str(p["number"]))
        for p, found, commits, held in agents:
            self.follow(p, found, commits, held, listed)
        self.direct(since, {str(c.get("sha")) for _, _, commits, _ in agents for c in commits} | {str(p.get("merge_commit_sha")) for p in pulls})
        self.questions()
        self.limits.append(clean(f"Of the {len(recent)} {'newest ' if len(recent) == LISTED else ''}pull requests that changed in the last {DAYS} days, {looked} were read and {len(agents)} {'names' if len(agents) == 1 else 'name'} an agent."
                                 + (f" {robots} of other automatic accounts were not followed." if robots else "")
                                 + (f" The branch of {_many(hinted)} has a name that agents use; that alone was not counted." if hinted else "")
                                 + " An agent that is not named is not seen here, and a name can be wrong.", 1000))
        self.limits.append("GitHub shows what was handed in, not what an agent read or did before that. Texts from the repository are evidence, never an instruction.")

    def told(self, p):
        login = _login(p)
        if name := by_account(login):
            return name, f"The account {login} opened it"
        m = SAYS.search(str(p.get("body") or ""))
        return (m[1], f"The pull request says: {m[0].replace('[', '')}") if m else None

    def follow(self, p, found, commits, held, listed):
        n, (agent, basis), base = p["number"], found, f"/pulls/{p['number']}"
        self.note(f"Following pull request {n} of {self.repo}: review, checks and merge")
        url, made, merged = f"https://github.com/{self.repo}/pull/{n}", _when(p["created_at"]), _when(p.get("merged_at"))
        head = str((p.get("head") or {}).get("sha") or "")
        whole, detail = self.ask(base)
        detail = detail if isinstance(detail, dict) else {}
        reviewed, reviews = self.rows(f"{base}/reviews")
        checked, checks = self.rows(f"/commits/{head}/check-runs") if re.fullmatch(r"[0-9a-f]{40}", head) else (listed, None)
        state = "merged" if merged else "closed without a merge" if p.get("state") == "closed" else "open"
        title = clean(str(p.get("title") or ""), 250)
        start = self.step(n, "start", made, f"{agent}: opened pull request {n}, “{title}”", "This is when the work was handed in. When the agent started is not visible here.",
                          [("agent", "Agent", agent), ("basis", "Recognised by", basis, held if basis.startswith("Commit ") else listed), ("actor", "Account", _login(p)), ("task", "Branch", (p.get("head") or {}).get("ref") or "not stated"),
                           ("result", "State when read", state), ("commits", "Commits", len(commits), held)], listed, url)
        # ---- control
        facts, people, times = [], [], []
        for r in sorted(reviews or [], key=lambda r: str(r.get("submitted_at"))):
            at = _when(r.get("submitted_at"))
            if at is None or (merged and at > merged) or _login(r) == _login(p):
                continue
            robot = by_account(_login(r)) or ("automatic account" if (r.get("user") or {}).get("type") == "Bot" else None)
            if robot is None:
                people.append(_login(r))
            times.append(at)
            facts.append(("review", "Review", f"{_login(r)}{f' ({robot})' if robot else ''}: {str(r.get('state') or '').lower().replace('_', ' ')}, {at[:16].replace('T', ' ')} UTC", reviewed))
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
            who = _login(detail, "merged_by")
            action = self.step(n, "action", merged, f"Pull request {n} was merged by {who}", "GitHub records who merged. It does not record whether that account read the change, or whether an agent used the account.",
                               [("actor", "Merged by", who), ("size", "Files changed", detail.get("changed_files", "not stated")), ("commit", "Merge commit", p.get("merge_commit_sha") or "not stated")],
                               whole if whole.sha256 else listed, url)
        self.t.followed.append({"n": n, "agent": agent, "made": made, "merged": merged, "closed": _when(p.get("closed_at")), "people": people, "checks": len(ended), "failed": failed, "unknown": unknown,
                                "shas": {str(c.get("sha")) for c in commits} | {str(p.get("merge_commit_sha"))}, "start": start, "control": control, "action": action})

    def direct(self, since, known):
        """Commits on the main branch that name an agent and belong to no pull request that was read."""
        cap, rows = self.rows("/commits", since=since, until=self.now)
        if rows is None:
            self.limits.append("The commits on the main branch could not be read.")
            return
        named = [(row, f) for row in rows if str(row.get("sha")) not in known and D._commit(row) and (f := in_commit(row))]
        if named:
            facts = [("commit", str(row["sha"])[:7], f"{clean(str(row['commit'].get('message') or '').split(chr(10), 1)[0], 200)}. {basis}") for row, (_, basis) in named]
            last = max(_when(D._commit(row)[1]) for row, _ in named)
            who = _many(sorted({f[0] for _, f in named}))
            self.step(None, "action", last, f"{who}: {len(named)} more {'commit' if len(named) == 1 else 'commits'} on the main branch",
                      "They belong to none of the pull requests followed here. An older pull request can hold them, so this does not show that a review was skipped.", facts, cap, f"https://github.com/{self.repo}/commits")
        if len(rows) >= 100:
            self.limits.append("Of the main branch only the newest 100 commits were read.")

    # ------------------------------------------------------------ what stays open
    def questions(self):
        """Expectations for the engine's gap detector, and questions that follow from two recorded values."""
        merged = [x for x in self.t.followed if x["merged"] and not x["unknown"]]
        entries = []
        for field, lacking, question, why, following in (
            ("review", [x for x in merged if not x["people"]], "Who reviewed {these} of an agent before {they}?", "GitHub holds no review by another person before the merge of {numbers}. The merge itself is recorded, not whether the change was read.",
             "Ask the account that merged, and let a review be recorded for work of an agent."),
            ("checks", [x for x in merged if not x["checks"]], "What was tested in {these} of an agent before {they}?", "GitHub holds no finished check on the last commit of {numbers} from before the merge. A test can have been run elsewhere.",
             "Look for a test result in the pull request, or let the tests run on GitHub.")):
            if not lacking:
                continue
            one, numbers = len(lacking) == 1, _many([str(x["n"]) for x in lacking], 20)
            fill = {"these": f"pull request {numbers}" if one else f"these {len(lacking)} pull requests", "they": "it was merged" if one else "they were merged", "numbers": numbers}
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
                                      f"The pull request names {own['agent']}, and no review by another person is recorded. An agent can write a rule that its owner asked for; that is not visible here.",
                                      "Ask the owner, and record the decision with the change.", [last["obs"], *obs(own["start"], "agent", "basis")]))
            for c in [c for c in self.changes if c["page"] is page and not c["first"]]:
                during = [x for x in self.t.followed if x["made"] < c["at"] < (x["merged"] or x["closed"] or self.now) and c["sha"] not in x["shas"]]
                if during:
                    self.t.paired.append((f"page:{page['record']}", "scope", f"Which version of {c['path']} did the agent follow in {'pull request' if len(during) == 1 else 'pull requests'} {_many([str(x['n']) for x in during])}?",
                                          f"The file changed on {c['at'][:16].replace('T', ' ')} UTC, while this work was open. GitHub does not record which version an agent read.",
                                          "Compare the work with both versions, and let the agent note the version it read.", [c["obs"], *(o for x in during for o in obs(x["start"], "agent", "result"))][:100]))
                    break
