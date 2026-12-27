"""From a vulnerability to the projects that acted on it: who did what, with which information, and what came next.

The official records end where a project takes a vulnerability up. Public issues and pull requests that name the CVE go on
from there. Each link is read from the reply that holds it: the account and app that GitHub records, a state that a
program kept in the text, a sentence that names the CVE, a number that an answer refers to. The order of dated events is
shown and never called a cause. What a source does not say becomes a question, not a conclusion.
"""
from __future__ import annotations

import itertools
import re
import types

from . import agent_signals as A
from . import use_ngbse
from .conclude import clean
from .receivers import RULES

use_ngbse()
import sil_connect as C  # noqa: E402
import sil_sources as S  # noqa: E402

ISSUES, PULLS, ANSWERS, LISTED = 3, 5, 8, 5        # what is followed at most in the chosen project; more than LISTED numbers is a list of many
SHOWN, HINTS = 200, 3
REQUESTS = 5 + 2 * ISSUES + 1 + 3 * PULLS
OWN = "-org:E-AI-MODEL"                            # what this project writes about a finding is no other party
FLAG = re.compile(r"secur|vulnerab|critical", re.I)
AGENT_LINE = re.compile(r"(?im)^AI-Agent:[ \t]*([^\n]{2,100})$")
KIND = {"workflow": "an automatic workflow", "program": "a GitHub app", "organisation": "an organization", "unknown": "an account; whether a person or a program uses it is not recorded"}


def fixed_versions(doc):
    """{(product, version): range} for the versions that end the vulnerability according to its own record."""
    out = {}
    for row in ((doc or {}).get("containers") or {}).get("cna", {}).get("affected") or []:
        for v in (row.get("versions") or []) if isinstance(row, dict) else []:
            end = v.get("lessThan") if isinstance(v, dict) and v.get("status") == "affected" else None
            if end and C.version(end) and row.get("product"):
                out[(str(row["product"]).lower(), C.version(end))] = str(end)
    return out


def actor(row):
    """(login, what GitHub records about it, name of an agent or None)."""
    who = S.account(row.get("user"), row.get("performed_via_github_app"))
    if not who:
        return "an unknown account", KIND["unknown"], None
    kind = C.actors("", account=who)[0][1]
    return who["login"], KIND[kind], A.by_account(who["login"]) or A.by_account(who["app"])


def sentences(text, cve, words=(), limit=3):
    """The sentences that name the CVE, or a word of the state the thread keeps. Quoted as they stand, never followed."""
    text = re.sub(r"<!--.*?-->", " ", str(text or ""), flags=re.S)
    parts = [re.sub(r"\s+", " ", p).strip() for p in re.split(r"(?<=[.!?])\s+|\n+", text)]
    hits = [p for p in parts if cve in p.upper()] + [p for p in parts if cve not in p.upper() and words and all(w.lower() in p.lower() for w in words)]
    return [clean(p, 500) for p in dict.fromkeys(hits)][:limit]


class Follow:
    """Adds the steps to a record trace `r` (agent_record.Record), which owns the requests, the journal and the questions."""

    def __init__(self, r, fixed, repo=None):
        """Lists every project that was found. Only the one that the reader chose is followed."""
        self.r, self.fixed, self.chains, self.agents, self.flags, self.projects = r, fixed, [], [], [], []
        issues, more_issues = self.search("issue")
        pulls, more_pulls = self.search("pr")
        rules, _ = self.search("pr", rules=True)        # among hundreds of version updates the publishers of detection rules fell outside the first hundred
        by, found = {}, [*issues, *pulls, *rules]
        if repo:                                   # the search over all projects can be cut off, so the chosen one is asked itself
            found += [*self.search("issue", repo)[0], *self.search("pr", repo)[0]]
        for row in {(x["repo"], x["number"]): x for x in found}.values():
            name = repo if repo and row["repo"].lower() == repo.lower() else row["repo"]
            by.setdefault(name, ([], []))[row["pull"]].append(row)
        for rows, made in by.values():
            rows.sort(key=lambda r: (not r["kept"], r["ids"], -r["comments"], r["number"]))
            made.sort(key=lambda r: (not r["merged"], r["ids"], r["number"]))
        if repo:
            rows, made = by.get(repo, ([], []))
            self.thread(repo, [r["number"] for r in rows[:ISSUES]], [r["number"] for r in made])
            if not self.chains:
                self.r.limits.append(clean(f"Nothing that names {r.cve} could be read in {repo}. That does not show that the project did nothing.", 1000))
        self.projects = self.listed(by, repo)
        if by:
            self.r.limits.append(clean(f"Public issues or pull requests that name {r.cve} were found in {'at least ' if more_issues or more_pulls else ''}{len(by)} {'repository' if len(by) == 1 else 'repositories'}. "
                                       + (f"Only {repo} was followed." if repo else "None was followed yet: that is the choice of the reader.")
                                       + (f" The list shows the first {SHOWN}." if len(by) > SHOWN else ""), 1000))
        else:
            self.r.limits.append(f"No public issue or pull request that names {r.cve} was read. A project can have acted without naming it, or the search did not answer.")

    def listed(self, by, chosen):
        """Every project with what is visible in it. A suggestion rests on those facts and is no judgement about weight."""
        short = {k: ([r for r in v[0] if r["kept"] or r["ids"] <= LISTED], [r for r in v[1] if r["ids"] <= LISTED]) for k, v in by.items()}
        order = self.order(short)
        acted = [k for k in order if any(r["kept"] or r["comments"] for r in short[k][0]) or any(p["merged"] for p in short[k][1])]
        hinted = acted[:HINTS]
        rest = [k for k in order if k not in hinted] + sorted((k for k in by if k not in order), key=str.lower)
        names = [*hinted, *rest]
        if chosen in names[SHOWN:]:
            names = [chosen, *(k for k in names if k != chosen)]
        out = []
        for k in names[:SHOWN]:
            issues, pulls = by[k]
            top = [*short[k][0], *short[k][1], *issues, *pulls][0]
            out.append({"repo": k, "title": clean(top["title"], 160), "url": f"https://github.com/{k}/{'pull' if top['pull'] else 'issues'}/{top['number']}", "issues": len(issues), "answers": sum(r["comments"] for r in issues),
                        "pulls": len(pulls), "merged": sum(p["merged"] for p in pulls), "flag": any(r["kept"] for r in issues), "many": k not in order, "suggested": k in hinted, "followed": k == chosen})
        return out

    @staticmethod
    def order(by):
        """Which projects come first. Plain facts in a fixed order, no score.

        A kept security flag, then an issue together with a pull request. After that an issue and a pull request take turns:
        merged version updates are many and would push out the issues, where people and programs say what they did and why."""
        fewest = lambda k: (min(r["ids"] for r in [*by[k][0], *by[k][1]]), k.lower())
        keys = sorted((k for k in by if any(by[k])), key=fewest)
        kept = [k for k in keys if any(r["kept"] for r in by[k][0])]
        both = sorted((k for k in keys if k not in kept and all(by[k])), key=lambda k: not any(p["merged"] for p in by[k][1]))
        told = sorted((k for k in keys if k not in kept and not by[k][1]), key=lambda k: not any(r["comments"] for r in by[k][0]))
        made = sorted((k for k in keys if not by[k][0]), key=lambda k: not any(p["merged"] for p in by[k][1]))
        turns = [k for pair in itertools.zip_longest(told, made) for k in pair if k]
        return [*kept, *both, *turns]

    def kept(self, body):
        """[(label, item, row, flags, versions)]: what a program kept in this text about the version that ends this CVE."""
        out = []
        for state in S.machine_states(body):
            for item, row in state["state"].items():
                if not isinstance(row, dict):
                    continue
                flags = [(k, v) for k, v in row.items() if FLAG.search(k) and isinstance(v, bool)]
                fits = [(k, v) for k, v in row.items() if isinstance(v, str) and C.version(v) and (str(item).lower(), C.version(v)) in self.fixed]
                if flags and fits:
                    out.append((state["label"] or "a state without a name", item, row, flags, fits))
        return out

    # ------------------------------------------------------------ reading
    def get(self, path, params=()):
        """A reply that must hold an object or a list. What does not answer is no absence."""
        self.r.note(f"Following {self.r.cve} into public projects")
        cap = self.r.fetcher.get("api.github.com", path, params)
        try:
            return cap, cap.json() if cap.status == "observed" else None
        except ValueError:
            return cap, None

    def search(self, kind, repo=None, rules=False):
        """The issues with the most answers first: an answer shows that someone reacted, and the best match of GitHub does not. With a repository: all of its own."""
        q = f'"{self.r.cve}" is:{kind} ' + (f"repo:{repo}" if repo else " ".join(f"repo:{r}" for r in RULES) if rules else OWN)
        cap, doc = self.get("/search/issues", [("q", q), *([("sort", "comments")] if kind == "issue" else []), ("per_page", 100)])
        items = doc.get("items") if isinstance(doc, dict) else None
        if not isinstance(items, list):
            self.r.missed.append(f"the GitHub search for {'issues' if kind == 'issue' else 'pull requests'}{f' in {repo}' if repo else ' of the publishers of detection rules' if rules else ''}")
            return [], False
        out = []
        for row in items:
            m = re.fullmatch(r"https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/(?:issues|pull)/(\d{1,9})", str((row or {}).get("html_url")))
            if m and S.REPO.fullmatch(m[1]) and m[1] != "CVEProject/cvelistV5" and m[1] != "github/advisory-database":
                out.append({"repo": m[1], "number": int(m[2]), "comments": int(row.get("comments") or 0), "ids": len(S.identifiers(f"{row.get('title')}\n{row.get('body')}")),
                            "title": str(row.get("title") or ""), "pull": kind == "pr", "kept": bool(self.kept(row.get("body"))), "merged": bool((row.get("pull_request") or {}).get("merged_at"))})
        return out, int(doc.get("total_count") or 0) > len(items)

    def plain(self, name, cap, url):
        """A source without a line of its own in the list of sources, such as the answers in an issue that is listed."""
        return types.SimpleNamespace(name=name, cap=cap, url=url)

    # ------------------------------------------------------------ one project
    def thread(self, repo, issues, pulls):
        chain, refs, read = [], [], []
        for number in sorted(issues):
            if (found := self.issue(repo, number, chain)) is not None:
                read.append(number)
                refs += found
        listed = self.pulls_about(repo, read) if read else []
        made = [m for n in list(dict.fromkeys([*pulls, *listed]))[:PULLS] if (m := self.pull(repo, n, read, n in refs, chain))]
        if chain:
            self.chains.append((repo, chain))
        for flag in [f for f in self.flags if f["repo"] == repo]:
            later = f"Later here: {'; '.join(made)}. Which of these changed the way it decides is not judged. " if made else "No pull request that follows it was found. "
            self.r.ask(flag["step"], "control", f"Does the program behind {flag['label']} in {repo} now recognise {flag['item']} {flag['version']} as a security update?",
                       f"It kept {flag['flag']}: false for the version that ends {self.r.cve} according to its record. {clean(later, 330)}",
                       "Read the changed files of the pull requests above, and test the program with this version.", {"state"})

    def pulls_about(self, repo, issues):
        """The recent pull requests that refer to one of these issues in their text or in the name of their branch, oldest first."""
        cap, rows = self.get(f"/repos/{repo}/pulls", [("state", "all"), ("sort", "updated"), ("direction", "desc"), ("per_page", 50)])
        if not isinstance(rows, list):
            self.r.missed.append(f"the pull requests of {repo}")
            return []
        return sorted(p["number"] for p in rows if isinstance(p, dict) and type(p.get("number")) is int and self.about(p, repo, issues)[0])

    def about(self, doc, repo, issues):
        """(whether it belongs here, the issues it refers to)."""
        text = f"{doc.get('title')}\n{doc.get('body')}"
        branch = str((doc.get("head") or {}).get("ref") or "")          # such as fix/53-what-it-reports
        points = [n for n in issues if re.search(rf"(?<![\w/&])#{n}\b|github\.com/{re.escape(repo)}/issues/{n}\b", text) or re.search(rf"(?:^|/)(?:issue-?)?{n}(?:-|$)", branch)]
        return self.r.cve in text.upper() or bool(points), points

    def issue(self, repo, number, chain):
        cve, base = self.r.cve, f"/repos/{repo}/issues/{number}"
        cap, doc = self.get(base)
        if not isinstance(doc, dict) or not S.iso(doc.get("created_at")):
            self.r.missed.append(f"issue {number} of {repo}")
            return None
        url = f"https://github.com/{repo}/issues/{number}"
        src = self.r.source(f"{repo} issue #{number}", cap, url, S.iso(doc.get("updated_at")), 1 + int(doc.get("comments") or 0))
        who, kind, agent = actor(doc)
        said = sentences(f"{doc.get('title')}\n{doc.get('body')}", cve)
        step = self.r.step(src, "start", S.iso(doc["created_at"]), f"{who} opened issue #{number} in {repo}", "The names and times are those that GitHub records." + ("" if said else f" The issue itself does not name {cve}; the search found it through its answers."),
                           [("party", "Opened by", who), ("actor", "GitHub records it as", kind), ("agent", "Agent", agent or ""), ("title", "Title", clean(str(doc.get("title") or ""), 300)), *(("sentence", f"Names {cve}", t) for t in said)], place=f"Issue #{number}")
        chain.append((step, f"{who} opened issue #{number}", cap))
        self.named(agent, f"the account {who} opened issue #{number} in {repo}", src.cap)
        words = self.state(repo, src, doc, step, chain)
        return self.answers(repo, number, words, chain) if int(doc.get("comments") or 0) else []

    def state(self, repo, src, doc, opened, chain):
        """What a program kept for itself in the text. Decoded as data. Only a flag about the version that ends this CVE is told."""
        words = ()
        for label, item, row, flags, fits in self.kept(doc.get("body")):
            for flag, value in flags:
                told = str(value).lower()
                made = self.r.step(src, "action", opened["at"], f"A program kept {flag}: {told} for {item} {fits[0][1]} in {repo}",
                                   "Decoded from the text of the issue and read as data. The text can have been edited after the issue was opened; the time is that of the opening.",
                                   [("state", "State", f"{item}: {flag} = {told}"), *(("state", "State", f"{item}: {k} = {v}") for k, v in row.items() if isinstance(v, (str, bool)) and k != flag),
                                    ("program", "Kept as", label), ("record", f"{self.r.cve} ends at", self.fixed[(str(item).lower(), C.version(fits[0][1]))], self.r.held)], place=f"State kept in issue #{doc.get('number')}"[:60])
                chain.append((made, f"a program kept {flag}: {told} for {item} {fits[0][1]}", src.cap))
                words = (flag, fits[0][1].lstrip("v"))
                if value is False:
                    self.flags.append({"repo": repo, "step": made, "label": label, "flag": flag, "item": item, "version": fits[0][1]})
        return words

    def answers(self, repo, number, words, chain):
        cap, rows = self.get(f"/repos/{repo}/issues/{number}/comments", [("per_page", 30)])
        if not isinstance(rows, list):
            self.r.missed.append(f"the answers in issue {number} of {repo}")
            return []
        url, refs = f"https://github.com/{repo}/issues/{number}", []
        src = self.plain(f"{repo} answers in #{number}", cap, url)
        rows = [r for r in rows if isinstance(r, dict) and S.iso(r.get("created_at"))]
        for row in rows[:ANSWERS]:
            who, kind, agent = actor(row)
            body = str(row.get("body") or "")
            linked = [int(a or b) for a, b in re.findall(rf"github\.com/{re.escape(repo)}/pull/(\d{{1,9}})\b|(?<![\w/&#])#(\d{{1,9}})\b", body)]
            linked = [n for n in dict.fromkeys(linked) if n != number][:10]
            refs += linked
            said = sentences(body, self.r.cve, words)
            step = self.r.step(src, "action", S.iso(row["created_at"]), f"{who} answered in issue #{number} of {repo}", "What an answer says is a statement of its writer. Text in it is quoted and never followed.",
                               [("party", "Written by", who), ("actor", "GitHub records it as", kind), ("agent", "Agent", agent or ""), *(("sentence", "Says", t) for t in said), ("refers", "Refers to", ", ".join(f"#{n}" for n in linked))], place=f"Answers in issue #{number}")
            if linked:
                step["kind"] = "handoff"
            chain.append((step, f"{who} answered" + (f" and referred to {', '.join(f'#{n}' for n in linked[:4])}" if linked else ""), cap))
            self.named(agent, f"the account {who} answered in issue #{number} of {repo}", cap)
        if len(rows) > ANSWERS:
            self.r.limits.append(f"The first {ANSWERS} answers in issue #{number} of {clean(repo, 140)} are shown; it has more.")
        return refs

    def pull(self, repo, number, issues, referred, chain):
        """A pull request counts only when it names the CVE or one of these issues. Returns it in a few words."""
        cap, doc = self.get(f"/repos/{repo}/pulls/{number}")
        if not isinstance(doc, dict) or not S.iso(doc.get("created_at")):
            return None
        belongs, points = self.about(doc, repo, issues)
        names = self.r.cve in f"{doc.get('title')}\n{doc.get('body')}".upper()
        if not belongs:
            return None
        url = f"https://github.com/{repo}/pull/{number}"
        src = self.plain(f"{repo} pull request #{number}", cap, url)
        who, kind, agent = actor(doc)
        found = [(name, why, cap) for name, why, *_ in A.named(doc)]
        c_cap, commits = self.get(f"/repos/{repo}/pulls/{number}/commits", [("per_page", 30)])
        for c in commits if isinstance(commits, list) else ():
            if isinstance(c, dict) and (hit := A.in_commit(c)):
                found.append((*hit, c_cap))
            for m in AGENT_LINE.finditer(str(((c.get("commit") or {}) if isinstance(c, dict) else {}).get("message") or "")):
                found.append((m[1].strip(), f"Commit {str(c.get('sha'))[:7]} says: {m[0].strip()}", c_cap))
        found = list({(n, w): (n, w, k) for n, w, k in found}.values())
        why = " and ".join(x for x in (f"names {self.r.cve}" if names else "", f"refers to issue {' and '.join(f'#{n}' for n in points)}" if points else "", "is referred to in an answer" if referred else "") if x)
        step = self.r.step(src, "action", S.iso(doc["created_at"]), f"{who} opened pull request #{number} in {repo}" + (f", with {found[0][0]} named" if found else ""), clean(f"It {why}. That links the two; it does not prove that the one caused the other.", 300),
                           [("party", "Opened by", who), ("actor", "GitHub records it as", kind), ("title", "Title", clean(str(doc.get("title") or ""), 300)), ("branch", "Branch", clean(str((doc.get("head") or {}).get("ref") or ""), 200)), *(("agent", "Agent", f"{n}: {w}"[:1000], k) for n, w, k in found[:6]),
                            *(("sentence", "Says", t) for t in sentences(doc.get("body"), self.r.cve))], place=f"Pull request #{number}")
        chain.append((step, f"{who} opened pull request #{number}" + (f", with {found[0][0]} named" if found else ""), cap))
        for name, words, held in found[:3]:
            self.named(name, f"{words}, in pull request #{number} of {repo}", held)
        title = clean(str(doc.get("title") or ""), 90)
        if at := S.iso(doc.get("merged_at")):
            by = str((doc.get("merged_by") or {}).get("login") or "an account that was not given")
            made = self.r.step(src, "action", at, f"{by} merged pull request #{number} in {repo}", "The change was taken into the project. Whether it reached any system is not shown.", [("party", "Merged by", by), ("merged", "Merged", at[:16].replace("T", " ") + " UTC"), *self.files(repo, doc)], place=f"Pull request #{number}")
            chain.append((made, f"{by} merged #{number}", cap))
            return f"#{number} “{title}”, merged"
        return f"#{number} “{title}”, {'closed without a merge' if doc.get('state') == 'closed' else 'still open'}"

    def files(self, repo, doc):
        """The names of the files that a merge changed; not what the change does."""
        sha = str(doc.get("merge_commit_sha") or "")
        cap, found = self.get(f"/repos/{repo}/commits/{sha}", [("per_page", 30)]) if re.fullmatch(r"[0-9a-f]{40}", sha) else (None, None)
        names = [str(f.get("filename")) for f in (found.get("files") or [] if isinstance(found, dict) else []) if isinstance(f, dict) and f.get("filename")]
        return [("files", "Files changed", clean(", ".join(names[:12]) + (f" and {len(names) - 12} more" if len(names) > 12 else ""), 1500), cap)] if names else []

    def named(self, agent, why, cap):
        if agent:
            self.agents.append((agent, why, cap))

    # ------------------------------------------------------------ together
    def facts(self):
        """One line per project for the summary, in the order of the recorded times."""
        out = []
        for repo, chain in self.chains:
            told = [words for _, words, _ in sorted(chain, key=lambda x: x[0]["at"])]
            out.append(("chain", "In this order", clean(f"{repo}: {' → '.join(told)}", 2000)))
        return out
