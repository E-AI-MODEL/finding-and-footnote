"""Which work on GitHub is that of an agent, told from metadata and not only from what a file or a person says.

Two levels, never mixed. "Named": GitHub's own record, an account, a session address or a line names the agent.
"Likely": nothing names one, but the traces point to an agent. One trace that carries a product's name is enough, such
as the branch claude/fix, and so is a label that says that AI made the work. "AI-assisted" says that a person had help. Of the other traces two different kinds have to agree, and at least one has to be of this very
work: its pace, the order of its tasks, its text, or its likeness to work of a known agent. Every trace is shown.
How often these rules are right was measured, see docs/agent-signals.md. Style of writing is not a trace.
"""
from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timezone
from statistics import median

ACCOUNTS = {"copilot": "GitHub Copilot", "copilot-swe-agent": "GitHub Copilot", "claude": "Claude", "chatgpt-codex-connector": "Codex", "codex": "Codex",
            "google-labs-jules": "Jules", "devin-ai-integration": "Devin", "cursor": "Cursor", "cursoragent": "Cursor", "lovable-dev": "Lovable",
            "gpt-engineer-app": "Lovable", "gemini-code-assist": "Gemini Code Assist", "coderabbitai": "CodeRabbit", "openhands-agent": "OpenHands"}
MAILS = {"noreply@anthropic.com": "Claude", "cursoragent@cursor.com": "Cursor", "codex@openai.com": "Codex", "noreply@openai.com": "Codex"}
CREDIT = re.compile(r"(?im)^(?:co-authored-by|assisted-by|generated-by):[ \t]*([^<\n]{0,120}?)[ \t]*<([^>\s]{3,120})>[ \t]*$")
SAYS = re.compile(r"(?i)(?<![a-z])generated (?:with|by) \[?(Claude Code|Codex|Cursor|Devin|Jules|GitHub Copilot|Lovable)\b")
# An address that an agent leaves of the session in which it worked. Only the start is matched; it is never opened.
SESSIONS = (("Claude", re.compile(r"https://claude\.ai/code/session[\w/-]*")), ("Codex", re.compile(r"https://chatgpt\.com/(?:s/cd_|codex/(?:tasks|cloud)/)[\w/-]*")),
            ("Devin", re.compile(r"https://app\.devin\.ai/sessions/[\w-]*")), ("Cursor", re.compile(r"https://(?:www\.)?cursor\.com/(?:background-agent|agents)[\w/?=&-]*")),
            ("Jules", re.compile(r"https://jules\.google\.com/(?:task|session)/[\w/-]*")))
BRANCH = re.compile(r"(?i)^(claude|codex|copilot|cursor|devin|jules|lovable|gemini)/")
LABELLED = re.compile(r"(?i)(?:^|[^a-z])(claude|codex|copilot|cursor|devin|jules|lovable|ai[ -](?:generated|authored|assisted))(?:$|[^a-z])")
PRODUCT = {"claude": "Claude", "codex": "Codex", "copilot": "GitHub Copilot", "cursor": "Cursor", "devin": "Devin", "jules": "Jules", "lovable": "Lovable", "gemini": "Gemini"}
SUMMARY, TESTS = re.compile(r"(?im)^#{1,4} *(?:summary|what changes|changes)\b"), re.compile(r"(?im)^#{1,4} *(?:test plan|testing|tests|validation|checks|checked)\b")
RAPID, RAPID_SECONDS = 5, 180


def by_account(login):
    return ACCOUNTS.get(re.sub(r"\[bot\]$", "", str(login or "").lower()))


def by_mail(mail):
    mail = str(mail or "").lower()
    m = re.fullmatch(r"\d+\+(.+)@users\.noreply\.github\.com", mail)
    return MAILS.get(mail) or (by_account(m[1]) if m else None)


def login(row, key="user"):
    return str((row.get(key) or {}).get("login") or "unknown account")


def session(text):
    return next(((name, m[0]) for name, rx in SESSIONS if (m := rx.search(str(text or "")))), None)


def in_commit(row):
    """(agent, the words that say so) from one commit, or None."""
    commit, short = row.get("commit") or {}, str(row.get("sha"))[:7]
    for role in ("author", "committer"):
        who = commit.get(role) or {}
        name = by_mail(who.get("email")) or by_account((row.get(role) or {}).get("login"))
        if name:
            return name, f"Commit {short} names {role} {who.get('name') or ''} <{who.get('email') or ''}>"
    for m in CREDIT.finditer(str(commit.get("message") or "")):
        if name := by_mail(m[2]):
            return name, f"Commit {short} says: {m[0].strip()}"
    if found := session(commit.get("message")):
        return found[0], f"Commit {short} links to a session: {found[1]}"
    return None


def named(pull, issue=None):
    """[(agent, what names it, which reply holds it, seen by a reader)] from a pull request and GitHub's record of it."""
    out, who, body = [], login(pull), str(pull.get("body") or "")
    if name := by_account(who):
        out.append((name, f"The account {who} opened it", "pull", True))
    slug = str(((issue or {}).get("performed_via_github_app") or {}).get("slug") or "")
    if name := by_account(slug):
        out.append((name, f"GitHub records that it was opened through the app {slug}", "issue", False))
    if m := SAYS.search(body):
        out.append((m[1], f"The pull request says: {m[0].replace('[', '')}", "pull", True))
    if found := session(body):
        out.append((found[0], f"The pull request links to a session: {found[1]}", "pull", True))
    for person in pull.get("assignees") or []:
        if isinstance(person, dict) and (name := by_account(person.get("login"))):
            out.append((name, f"The work is assigned to {person['login']}", "pull", True))
    return out


# The six kinds of work are those of the worker catalogue of EAIwork. The first word of a commit decides, in English or Dutch.
TASKS = (("check", r"test\w*|verif\w*|check\w*|cover\w*|validat\w*|assert\w*|review\w*|regress\w*|audit\w*|controleer\w*|controle\w*|toets\w*|bewaak\w*|ci"),
         ("combine", r"merge\w*|integrat\w*|combin\w*|document\w*|docs?|changelog|release\w*|report\w*|record|readme|publi\w*|beschrijf|leg|noteer"),
         ("plan", r"plan\w*|scope\w*|propos\w*|design\w*|roadmap|todo"), ("analyse", r"analy\w*|investigat\w*|measure\w*|profil\w*|benchmark\w*|inspect\w*|meet|onderzoek\w*"),
         ("search", r"search\w*|research\w*|collect\w*|gather\w*|fetch\w*|zoek\w*"))
SWITCHES, DAY_HOURS, PROFILE = 2, 14, 3


def task(subject):
    """The kind of work that one commit names."""
    plain = re.sub(r"^[\w.()/ -]{1,30}: *", lambda m: m[0] if re.match(r"(?i)(?:test|ci|docs)", m[0]) else "", subject).strip().lower()
    first = re.match(r"[a-z]+", plain)
    return next((kind for kind, rx in TASKS if first and re.fullmatch(rx, first[0])), "make")


def _work(commits):
    """[(time, kind of work)] in the order in which it was written."""
    out = []
    for c in commits or []:
        at = _seconds(((c.get("commit") or {}).get("author") or {}).get("date"))
        if at is not None and len(c.get("parents") or []) < 2:
            out.append((at, task(str((c.get("commit") or {}).get("message") or "").split("\n", 1)[0])))
    return sorted(out)


def tasks(commits):
    """How much of each kind of work, in words."""
    count = Counter(kind for _, kind in _work(commits))
    return ", ".join(f"{kind} {n}" for kind, n in count.most_common())


def working(commits):
    """{kind of trace: words} from how the commits follow each other."""
    work, out = _work(commits), {}
    if len(work) < RAPID:
        return out
    gap = median(b[0] - a[0] for a, b in zip(work, work[1:]))
    if gap <= RAPID_SECONDS:
        out["pace"] = f"{len(work)} commits were written with about {round(gap)} seconds between them"
    turns = sum({a[1], b[1]} == {"make", "check"} for a, b in zip(work, work[1:]))
    if turns >= SWITCHES:
        out["order"] = f"The work goes back and forth between making and checking {turns} times in {len(work)} commits"
    return out


def hours(commits, who, day):
    """The hours of one day in which an account wrote these commits."""
    found = {datetime.fromtimestamp(at, timezone.utc) for c in commits or [] if login(c, "author") == who
             and (at := _seconds(((c.get("commit") or {}).get("author") or {}).get("date"))) is not None}
    return sorted({at.hour for at in found if at.date().isoformat() == day})


def long_days(commits):
    """account -> words, for an account that wrote in so many hours of one day that a person would not have slept."""
    hours = {}
    for c in commits:
        who, at = login(c, "author"), _seconds(((c.get("commit") or {}).get("author") or {}).get("date"))
        if at is not None and who != "unknown account" and "[bot]" not in who:
            day = datetime.fromtimestamp(at, timezone.utc)
            hours.setdefault((who, day.date().isoformat()), set()).add(day.hour)
    out = {}
    for (who, day), found in sorted(hours.items()):
        if len(found) >= DAY_HOURS:
            out[who] = f"The account {who} wrote commits in {len(found)} different hours of {day}"
    return out


OF_COMMITS = ("pace", "messages", "signed", "commits")      # the other traits are read from the pull request itself


def traits(pull, commits):
    """How a pull request was made, without anything that names an agent."""
    body, ref = str(pull.get("body") or ""), str((pull.get("head") or {}).get("ref") or "")
    texts = [str((c.get("commit") or {}).get("message") or "").strip() for c in commits]
    own = [bool("\n" in t) for t in texts]
    signed = ((commits[0].get("commit") or {}).get("verification") or {}).get("verified") if commits else None
    return {"pace": "at high pace" if "pace" in working(commits) else "at an ordinary pace",
            "messages": "commits with an explanation" if own and all(own) else "commits of one line" if not any(own) else "commits of both kinds",
            "signed": "signed commits" if signed else "unsigned commits",
            "branch": "a branch that ends in a date" if re.search(r"20\d{6}$", ref) else "a branch with a kind in front" if "/" in ref else "a branch without a kind in front",
            "size": "a short text" if len(body) < 300 else "a text of middle length" if len(body) < 1500 else "a long text",
            "lists": "a text with lists" if re.search(r"(?m)^[-*] ", body) else "a text without lists",
            "bold": "a text with bold words" if "**" in body else "a text without bold words",
            "commits": "one commit" if len(commits) < 2 else "a few commits" if len(commits) < 8 else "many commits"}


def fingerprint(own, known):
    """(agent, words) when work looks like that of one known agent and not like that of the other ones.

    known: agent -> [(number, traits)]. Without work of a second agent to compare with there is no answer."""
    known = {agent: rows for agent, rows in known.items() if len(rows) >= PROFILE}
    if len(known) < 2:
        return None
    share = {agent: {k: sum(row.get(k) == v for _, row in rows) / len(rows) for k, v in own.items()} for agent, rows in known.items()}
    best, second = sorted(share, key=lambda a: -sum(share[a].values()))[:2]
    typical = [k for k in own if share[best][k] >= .7 and share[second][k] <= .35]
    against = [k for k in own if share[second][k] >= .7 and share[best][k] <= .35]
    if len(typical) < 2 or against:
        return None
    like = [n for n, row in known[best] if all(row.get(k) == own[k] for k in typical)]
    return best, f"It was made like {', '.join(map(str, like[:4]))} of {best}: {', '.join(own[k] for k in typical)}. The work of {second} here looks different"


def likely(pull, commits, habits, days=None, known=None):
    """(agent or None, [traces]) when the traces point to an agent that nothing names; None when they do not.

    habits: account -> Counter of the agents that are named in its other pull requests, with "" for none."""
    direct, own, account, agent = [], {}, [], None        # own: kind of trace -> its traces, so two of one kind count once
    if m := BRANCH.match(str((pull.get("head") or {}).get("ref") or "")):
        agent = PRODUCT[m[1].lower()]
        direct.append(f"The branch is called {pull['head']['ref']}")
    for label in pull.get("labels") or []:
        name = str(label.get("name") or "") if isinstance(label, dict) else ""
        if m := LABELLED.search(name):
            agent = agent or PRODUCT.get(m[1].lower())
            (own.setdefault("label", []) if "assisted" in m[1].lower() else direct).append(f"It carries the label {name}")
    own |= {kind: [words] for kind, words in working(commits).items()}
    body = str(pull.get("body") or "")
    if SUMMARY.search(body) and TESTS.search(body):
        own["text"] = ["The text has a summary and a test section, as coding agents often write"]
    looks = fingerprint(traits(pull, commits), known) if commits and known else None
    if looks:
        own["likeness"] = [looks[1]]
    if day := (days or {}).get(login(pull)):
        account.append(day)
    seen = habits.get(login(pull)) or Counter()
    usual, times_named = next(((a, n) for a, n in seen.most_common() if a), (None, 0))
    regular = times_named >= 2 and times_named * 2 >= sum(seen.values())
    if regular and not looks:
        account.append(f"{times_named} other pull requests of the same account name {usual}")
    if direct or (own and len(own) + len(account) >= 2):
        return agent or (looks[0] if looks else usual if regular else None), [*direct, *(words for traces in own.values() for words in traces), *account]
    return None


def _seconds(value):
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def habits(pulls, issues):
    out = {}
    for p in pulls:
        found = named(p, issues.get(p.get("number")))
        out.setdefault(login(p), Counter())[found[0][0] if found else ""] += 1
    return out


def hidden(found):
    """Whether only GitHub's own record names the agent, and no account, text or assignment does."""
    return bool(found) and not any(shown for *_, shown in found)


def lasted(start, end):
    """The time between two moments in words."""
    minutes = max(0, round((_seconds(end) - _seconds(start)) / 60))
    if minutes < 1:
        return "less than a minute"
    if minutes < 120:
        return f"{minutes} minute{'' if minutes == 1 else 's'}"
    return f"{round(minutes / 60)} hours" if minutes < 2880 else f"{round(minutes / 1440)} days"
