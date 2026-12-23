"""What agents do inside a repository: the ones that run there as a workflow, the tasks prepared for them, and what
their commits changed.

A workflow is an agent's when it calls a known agent action or program. When it only holds the key of a model provider or
the right to use a model, that is "likely". Any other workflow is automation and is counted apart. Nothing is run and no
text from the repository is followed; a file is read, and what it says is shown with its source.
"""
from __future__ import annotations

import re
from collections import Counter

from .agent_signals import in_commit, login, tasks
from .conclude import clean

# Known actions and programs. (name, pattern on one line of a workflow without its comments)
AGENTS = (("GitHub AI Moderator", r"uses:\s*[\"']?github/ai-moderator@"), ("GitHub AI Inference", r"uses:\s*[\"']?actions/ai-inference@"),
          ("Claude Code", r"uses:\s*[\"']?anthropics/claude-code(?:-base)?-action@|uses:\s*[\"']?anthropics/claude-code-security-review@|@anthropic-ai/claude-code|(?:^|[\s;&|])claude\s+(?:-p|--print)\b"),
          ("Codex", r"uses:\s*[\"']?openai/codex-action@|@openai/codex\b|(?:^|[\s;&|])codex\s+exec\b"),
          ("Gemini CLI", r"uses:\s*[\"']?google-github-actions/run-gemini-cli@|uses:\s*[\"']?google-gemini/gemini-cli-action@|@google/gemini-cli\b"),
          ("GitHub Copilot CLI", r"@github/copilot\b|(?:^|[\s;&|])copilot\s+(?:-p|--prompt)\b"), ("Cursor", r"(?:^|[\s;&|])cursor-agent\b"),
          ("OpenHands", r"uses:\s*[\"']?(?:All-Hands-AI|OpenHands)/"), ("PR-Agent", r"uses:\s*[\"']?(?:qodo-ai|Codium-ai|The-PR-Agent)/pr-agent@"),
          ("CodeRabbit", r"uses:\s*[\"']?coderabbitai/"), ("Aider", r"(?:^|[\s;&|])aider\s+--"), ("GitHub Agentic Workflows", r"\bgh-aw\b|uses:\s*[\"']?github(?:next)?/gh-aw"))
AGENTS = tuple((name, re.compile(rx, re.I)) for name, rx in AGENTS)
MODEL = (("the right to use GitHub Models", re.compile(r"^\s*models:\s*read\b")),
         ("a local model through Ollama", re.compile(r"\bollama\b", re.I)), ("a key for a model provider", re.compile(r"\b(?:ANTHROPIC|OPENAI|AZURE_OPENAI|GEMINI|GOOGLE_AI|MISTRAL|OPENROUTER|XAI|GROQ|DEEPSEEK)_API_KEY\b|\bCLAUDE_CODE_OAUTH_TOKEN\b")))
# Events that carry a text which people outside the team can write.
OUTSIDE = ("issues", "issue_comment", "pull_request_review_comment", "pull_request_target", "discussion", "discussion_comment")
# A text of someone else that GitHub fills in before the step runs.
INSERTS = re.compile(r"\$\{\{[^}]*github\.event\.(?:issue|comment|pull_request|discussion|review)\.(?:title|body)|\$\{\{[^}]*github\.head_ref")
PATH = re.compile(r"(?:[A-Za-z0-9_.@ -]{1,100}/){0,12}[A-Za-z0-9_.@ -]{1,100}")
WORKFLOW = re.compile(r"\.github/workflows/([A-Za-z0-9_.-]{1,90}\.ya?ml)")
RULES = re.compile(r"(?:.*/)?(?:AGENTS|CLAUDE|GEMINI)\.md|\.cursor/rules/[^/]+\.mdc|\.github/instructions/[^/]+\.instructions\.md")
PREPARED = (("agent", re.compile(r"(?:\.claude|\.github|\.codex|\.gemini)/agents/(?:.*/)?([^/]+?)(?:\.agent)?\.(?:md|toml)")),
            ("skill", re.compile(r"(?:\.claude|\.github|\.agents|\.codex)/skills/(?:.*/)?([^/]+)/SKILL\.md")),
            ("command", re.compile(r"(?:\.claude/commands|\.github/prompts|\.gemini/commands)/(?:.*/)?([^/]+?)(?:\.prompt)?\.(?:md|toml)")))
OTHERS = re.compile(r"(?:^|/)(?:node_modules|vendor|third_party|dist|\.venv|testdata|fixtures?)/")
TEST_FILE = re.compile(r"(?i)(?:^|/)(?:tests?|__tests__|specs?|e2e)/|(?:^|/)test_[^/]+$|[._-](?:test|spec|tests)\.[a-z]+$|_test\.[a-z]+$")
TEST_LINE = re.compile(r"^\+\s*(?:#\[(?:\w+::)?test\]|def test_|(?:it|test|describe)\(|func Test[A-Z]|@Test\b)", re.M)
CODE = re.compile(r"(?i)\.(?:rs|py|ts|tsx|js|jsx|mjs|go|java|kt|cs|cpp|cc|c|h|rb|php|swift|scala|ps1|sh)$")
GROUPS = {"plugins", "packages", "apps", "src", "crates", "libs", "services", "modules", "cmd", "internal"}
WORKFLOWS, WORKING, CHANGES = 40, 8, 20


def plain(text):
    """The lines of a workflow without comments."""
    return [line for raw in text.splitlines() if (line := re.sub(r"(?:^|\s)#.*$", "", raw).rstrip())]


def _block(lines, i):
    """The lines that stand under line i."""
    depth = len(lines[i]) - len(lines[i].lstrip())
    out = []
    for line in lines[i + 1:]:
        if len(line) - len(line.lstrip()) <= depth and not (line.lstrip().startswith("- ") and len(line) - len(line.lstrip()) == depth):
            break
        out.append(line)
    return out


def _names(value):
    return [v.strip().strip("\"'") for v in value.strip("[]{} ").split(",") if v.strip()]


def starts(lines):
    """What a workflow starts on."""
    for i, line in enumerate(lines):
        if not (m := re.match(r"[\"']?on[\"']?:\s*(.*)$", line)):
            continue
        if m[1]:
            return _names(m[1])
        block, out = _block(lines, i), []
        first = len(block[0]) - len(block[0].lstrip()) if block else 0
        for k, row in enumerate(block):
            if len(row) - len(row.lstrip()) != first:
                continue
            name = row.strip().removeprefix("- ").split(":")[0].strip("\"' ")
            under = " ".join(x.strip() for x in _block(block, k))
            kinds = re.search(r"types:\s*(\[[^\]]*\]|(?:- \w+ ?)+)", under)
            times = re.findall(r"cron:\s*[\"']?([^\"']+?)[\"']?(?= -|$)", under)
            detail = ", ".join(_names(kinds[1].replace("- ", ", ").strip(", ")) if kinds else times)
            out.append(f"{name} ({detail})" if detail else name)
        return out
    return []


def rights(lines):
    """(what it may change, whether the workflow says so itself)."""
    out, stated = [], False
    for i, line in enumerate(lines):
        if not (m := re.match(r"\s*permissions:\s*(.*)$", line)):
            continue
        stated = True
        if m[1].strip("\"'") == "write-all":
            out.append("everything")
        rows = _names(m[1]) if m[1].startswith("{") else [x.strip() for x in _block(lines, i)]
        out += [found[1] for x in rows if (found := re.match(r"[\"']?([\w-]+)[\"']?:\s*[\"']?write\b", x))]
    return list(dict.fromkeys(out)), stated


def workflow(text):
    """What one workflow says about an agent in it."""
    lines = plain(text)
    found = [(name, line.strip().removeprefix("- ")) for name, rx in AGENTS for line in lines if rx.search(line)]
    signs = [(word, line.strip()) for word, rx in MODEL for line in lines if rx.search(line)]
    can, stated = rights(lines)
    begins = starts(lines)
    names = list(dict.fromkeys(name for name, _ in found))
    given = [line.strip() for line in lines if INSERTS.search(line)]
    return {"given": given, "agents": names, "found": list(dict.fromkeys(line for _, line in found)), "signs": list(dict.fromkeys(word for word, _ in signs)), "starts": begins, "can": can, "stated": stated,
            "outside": [e for e in begins if e.split(" ")[0] in OUTSIDE], "gate": any("author_association" in x for x in lines), "waits": any(re.match(r"\s*environment:", x) for x in lines)}


def area(path):
    parts = path.split("/")
    return "files at the top" if len(parts) == 1 else "/".join(parts[:2]) if parts[0] in GROUPS and len(parts) > 2 else parts[0]


def nearest(path, rules):
    """The rule file that stands closest above a file."""
    folders = path.split("/")[:-1]
    for n in range(len(folders), -1, -1):
        here = "/".join(folders[:n])
        for rule in rules:
            if rule.rpartition("/")[0] == here:
                return rule
    return None


class Inside:
    """Adds what agents do inside to the trace of one repository."""

    ready = PREPARED

    def __init__(self, r):
        self.r, self.texts = r, {}          # texts: path -> (the reply, its text), of every file that was read

    def raw(self, path):
        """One file of the newest version."""
        cap = self.r.fetcher.get("raw.githubusercontent.com", f"/{self.r.repo}/{self.head}/{path}", accept={"text/plain"})
        if cap.status == "observed":
            self.texts.setdefault(path, (cap, cap.body.decode("utf-8", errors="replace")))
        return cap

    def tree(self):
        """Every path of the newest version, in one request. None when it could not be read."""
        r = self.r
        self.paths, self.cap, self.part = None, None, False
        newest = r.main[0][0] if r.main else None
        if newest is None and r.whole:                     # nothing changed in the last days; the files are still there
            newest = next((row for row in r.rows("/commits", until=r.now, per_page=1)[1] or [] if r.commit(row)), None)
        if newest is None:
            return
        self.head, self.at = str(newest["sha"]), r.when(r.commit(newest)[1])
        self.cap, doc = r.ask(f"/git/trees/{self.head}", recursive=1)
        rows = doc.get("tree") if isinstance(doc, dict) else None
        if isinstance(rows, list):
            self.paths = [str(x["path"]) for x in rows if isinstance(x, dict) and x.get("type") == "blob" and PATH.fullmatch(str(x.get("path"))) and not OTHERS.search(str(x["path"]))]
            self.part = bool(doc.get("truncated"))

    def rule_files(self):
        """Rule files by folder, those nearest to the top first."""
        found = [p for p in self.paths or [] if RULES.fullmatch(p)]
        return sorted(found, key=lambda p: (p.count("/"), p))

    def add(self, since):
        from .agent_code import Code        # it uses the patterns of this file
        r = self.r
        if self.paths is None:
            r.limits.append("The list of files could not be read, so workflows and rules in other folders were not looked at.")
        else:
            if self.part:
                r.limits.append("GitHub gave only a part of the list of files. A workflow or rule file can be missing here.")
            self.workflows(since)
            self.prepared()
            Code(self).add()
        self.changed()

    # ------------------------------------------------------------ agents that run here
    def workflows(self, since):
        r = self.r
        files = [p for p in self.paths if WORKFLOW.fullmatch(p)]
        files.sort(key=lambda p: (not re.search(r"(?i)(?:^|[^a-z])(?:ai|agent|claude|codex|gemini|copilot|llm)", p.rpartition("/")[2]), p))
        unread, other, working = [], [], []
        for i, path in enumerate(files[:WORKFLOWS], 1):
            r.note(f"Looking for agents in the workflows of {r.repo}. {i} of {min(len(files), WORKFLOWS)}")
            cap = self.raw(path)
            if cap.status != "observed":
                unread.append(path)
                continue
            seen = workflow(cap.body.decode("utf-8", errors="replace"))
            (working if seen["agents"] or seen["signs"] else other).append((path, cap, seen))
        working.sort(key=lambda w: not w[2]["agents"])
        for path, cap, seen in working[:WORKING]:
            self.one(path, cap, seen, since)
        if unread or len(files) > WORKFLOWS:
            r.limits.append(clean(f"Workflows that were not read: {len(unread) + max(0, len(files) - WORKFLOWS)} of {len(files)}. Whether an agent runs there is not known.", 1000))
        if len(working) > WORKING:
            r.limits.append(clean(f"More workflows point to an agent or a model, not shown one by one: {', '.join(p.rpartition('/')[2] for p, _, _ in working[WORKING:])}.", 1000))
        if other:
            r.limits.append(clean(f"{len(other)} other {'workflow runs' if len(other) == 1 else 'workflows run'} by fixed steps, without a sign of a model: {', '.join(p.rpartition('/')[2] for p, _, _ in other[:12])}{' and more' if len(other) > 12 else ''}. A script that calls a model in another file is not seen.", 1000))

    def one(self, path, cap, seen, since):
        r, name = self.r, path.rpartition("/")[2]
        run_cap, runs = r.ask(f"/actions/workflows/{name}/runs", per_page=1, created=f">={since[:10]}")
        last_cap, history = r.rows("/commits", path=path, until=r.now, per_page=1)
        sure = bool(seen["agents"])
        who = " and ".join(seen["agents"]) if sure else "a language model"
        facts = [("agent", "Agent" if sure else "Likely agent", who if sure else "not known which one"),
                 *(("basis", "Recognised by", line) for line in seen["found"][:4]), *(("basis", "Points to a model" if not sure else "Also has", word) for word in seen["signs"]),
                 ("starts", "Starts on", ", ".join(seen["starts"]) or "not recognised")]
        can = ", ".join(seen["can"]) if seen["can"] else "nothing, it only reads" if seen["stated"] else "not stated here; the setting of the repository decides"
        facts.append(("can", "May change", can))
        if seen["outside"]:
            facts.append(("outside", "Text from outside", f"It starts on {', '.join(e.split(' ')[0] for e in seen['outside'])}, which people outside the team can write. " + ("The workflow looks at who wrote it" if seen["gate"] else "The workflow itself does not look at who wrote it; the action can")))
        facts += [("given", "Puts in a text", line[:300]) for line in seen["given"][:3]]
        if seen["waits"]:
            facts.append(("waits", "Waits for", "an environment, which can ask a person first"))
        total, newest = (runs.get("total_count"), (runs.get("workflow_runs") or [None])[0]) if isinstance(runs, dict) else (None, None)
        when = None
        if isinstance(total, int):
            facts.append(("runs", "Runs in 30 days", str(total), run_cap))
            if isinstance(newest, dict) and newest.get("created_at"):
                when = r.when(newest["created_at"])
                facts.append(("last", "Last run", f"{when[:16].replace('T', ' ')} UTC, on {newest.get('event')}, {newest.get('conclusion') or newest.get('status')}", run_cap))
        else:
            facts.append(("runs", "Runs in 30 days", "could not be read", run_cap))
        changed = next((row for row in history or [] if r.commit(row)), None)
        if changed:
            at = r.when(r.commit(changed)[1])
            when = when or at
            facts.append(("changed", "Workflow last changed", f"{at[:10]} by {login(changed, 'author')}: {clean(str(changed['commit'].get('message') or '').split(chr(10), 1)[0], 160)}", last_cap))
        ran = f", {total} {'run' if total == 1 else 'runs'} in 30 days" if isinstance(total, int) else ""
        made = r.step(None, "action" if total else "start", when or r.now, f"{who} works in this repository: {name}{ran}" if sure else f"A language model likely works in {name}{ran}",
                      "Read from the workflow file. What the agent wrote or decided in a run is not in it.", facts, cap, f"https://github.com/{r.repo}/blob/{self.head}/{path}", "observed" if sure else "inferred", place=f"Runs here: {name}"[:60])
        if (seen["can"] or not seen["stated"]) and not seen["waits"]:
            r.t.paired.append((made["id"], "control", f"Who checks what {who} does in {name}?", (f"It may change {', '.join(seen['can'])}" if seen["can"] else "The workflow does not say what it may change") + ", and the workflow names no approval by a person.",
                               "Look at its last runs, compare a few results with what a person would have done, and note who does that.", [f["observation"] for f in made["facts"] if f["field"] in {"can", "outside", "runs", "basis"}]))
        if seen["given"] or seen["outside"]:
            r.t.paired.append((made["id"], "scope", f"Can a text from outside give an order to {who} in {name}?", ("The workflow puts the text of an issue, comment or pull request into its steps." if seen["given"] else f"It starts on a text that people outside the team can write: {', '.join(e.split(' ')[0] for e in seen['outside'])}.")
                               + (f" The agent may change {', '.join(seen['can'])}." if seen["can"] else ""), "Give the agent no more rights than its task needs, and test it with a harmless comment that asks for something else.", [f["observation"] for f in made["facts"] if f["field"] in {"given", "outside", "can", "basis"}]))

    def prepared(self):
        """Agents, skills and commands that lie ready in the repository."""
        r, facts = self.r, []
        for kind, rx in PREPARED:
            facts += [("prepared", kind.capitalize(), f"{m[1]} ({p})") for p in self.paths if (m := rx.fullmatch(p))]
        if facts:
            count = Counter(f[1].lower() for f in facts)
            r.step(None, "start", self.at, f"Ready for agents here: {', '.join(f'{n} {k if n == 1 else k + chr(115)}' for k, n in count.items())}",
                   "These describe tasks that an agent can be given. Whether they were used is not visible.", facts[:60], self.cap, f"https://github.com/{r.repo}/tree/{self.head}", place="Prepared tasks")

    # ------------------------------------------------------------ what their work changed
    def changed(self):
        r = self.r
        work, seen = [], set()
        for p, found, commits in r.agents_read:
            if found["sure"] and p.get("merged_at") and p.get("merge_commit_sha"):
                work.append((r.when(p["merged_at"]), str(p["merge_commit_sha"]), found["agent"], f"Pull request {p['number']}: {clean(str(p.get('title') or ''), 160)}"))
                seen |= {str(p["merge_commit_sha"]), *(str(c.get("sha")) for c in commits)}
        for row, _ in r.main:
            if str(row.get("sha")) not in seen and len(row.get("parents") or []) < 2 and (f := in_commit(row)):
                work.append((r.when(r.commit(row)[1]), str(row["sha"]), f[0], clean(str(row["commit"].get("message") or "").split("\n", 1)[0], 180)))
        work = sorted((w for w in work if re.fullmatch(r"[0-9a-f]{40}", w[1])), reverse=True)
        if not work:
            return
        rules, facts, areas, bare, agents, unread, files_seen = self.rule_files(), [], Counter(), [], Counter(), 0, set()
        for i, (at, sha, agent, title) in enumerate(work[:CHANGES], 1):
            r.note(f"Reading what agents changed in {r.repo}. {i} of {min(len(work), CHANGES)}")
            cap, doc = r.ask(f"/commits/{sha}")
            files = [f for f in doc["files"] if isinstance(f, dict) and f.get("filename")] if isinstance(doc, dict) and isinstance(doc.get("files"), list) else None
            if files is None:
                unread += 1
                continue
            names = [str(f["filename"]) for f in files]
            files_seen |= set(names)
            here = list(dict.fromkeys(area(n) for n in names))
            areas.update(here)
            agents[agent.removesuffix(" Code")] += 1
            tested = any(TEST_FILE.search(n) for n in names) or any(TEST_LINE.search(str(f.get("patch") or "")) for f in files)
            code = any(CODE.search(n) for n in names)
            near = list(dict.fromkeys(x for n in names if (x := nearest(n, rules))))
            stats = doc.get("stats") or {}
            facts.append(("change", f"{at[:10]}, {agent}"[:40], f"{title}. {len(files)} {'file' if len(files) == 1 else 'files'} in {', '.join(here[:5])}, +{stats.get('additions', '?')} -{stats.get('deletions', '?')}; kind of work: {tasks([doc]).rsplit(' ', 1)[0] or 'make'}; "
                          + ("tests changed" if tested else "no test changed" if code else "no code") + (f"; nearest rules today: {', '.join(near[:4])}" if near else ""), cap))
            if code and not tested:
                bare.append(sha)
        if unread:
            r.limits.append(f"What {unread} {'piece' if unread == 1 else 'pieces'} of work of agents changed could not be read.")
        if len(work) > CHANGES:
            r.limits.append(f"Of {len(work)} pieces of work that name an agent, the newest {CHANGES} were opened to see what they changed.")
        if not facts:
            return
        *most, last = agents
        who = f"{', '.join(most)} and {last}" if most else last
        made = r.step(None, "action", work[0][0], f"{who} changed {len(files_seen)} {'file' if len(files_seen) == 1 else 'files'} in {len(facts)} {'piece' if len(facts) == 1 else 'pieces'} of work, most often in {', '.join(a for a, _ in areas.most_common(3))}",
                      "Merged work of the last 30 days that names an agent. A person can have written a part of it.", facts, facts[0][3], f"https://github.com/{r.repo}/commits", place="What agents changed")
        if bare:
            r.t.paired.append((made["id"], "control", f"What shows that {len(bare)} of these {len(facts)} changes work?" if len(facts) > 1 else "What shows that this change works?",
                               f"{'They change' if len(bare) > 1 else 'It changes'} code and no test that was recognised. A check can have run, or a person can have tried it.", "Open the pull request and look for a test, a check or a note of what was tried.",
                               [f["observation"] for f in made["facts"] if "; no test changed" in f["value"]]))
