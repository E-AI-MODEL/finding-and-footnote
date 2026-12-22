"""Agent documentation as dated observations for the native NGBSE ledger.

What an administrator of an AI agent relies on is often one sentence: what is on by default, what a stop
really stops, whether earlier access survives, who has to approve, which route a rule does not cover.
This adapter reads a fixed list of public, versioned pages, keeps those sentences per subject and records
the version before and after the research window. NGBSE's own temporal_change rule finds the change.
The code here only phrases the question; it never claims a loss, an incident or runtime behavior.
"""
from __future__ import annotations

import difflib
import json
import re

from . import use_ngbse

use_ngbse()
import sil_sources as S  # noqa: E402

# record: (channel, repository, path). Fixed on purpose: no page is ever added from retrieved text. At most two
# pages per publisher, so no single product fills the report. OpenAI's, Anthropic's and Google's help centers are
# not versioned publicly; what cannot be read in two dated versions is not on this list.
WATCH = {
    "openai:human-in-the-loop": ("docs-openai", "openai/openai-agents-python", "docs/human_in_the_loop.md"),
    "openai:guardrails": ("docs-openai", "openai/openai-agents-python", "docs/guardrails.md"),
    "claude-code:changelog": ("docs-claude", "anthropics/claude-code", "CHANGELOG.md"),
    "gemini-cli:policy-engine": ("docs-gemini", "google-gemini/gemini-cli", "docs/reference/policy-engine.md"),
    "gemini-cli:trusted-folders": ("docs-gemini", "google-gemini/gemini-cli", "docs/cli/trusted-folders.md"),
    "grok-build:background-tasks": ("docs-grok", "xai-org/grok-build", "crates/codegen/xai-grok-pager/docs/user-guide/20-background-tasks.md"),
    "grok-build:permissions": ("docs-grok", "xai-org/grok-build", "crates/codegen/xai-grok-pager/docs/user-guide/22-permissions-and-safety.md"),
    "entra:conditional-access-agents": ("docs-entra", "MicrosoftDocs/entra-docs", "docs/identity/conditional-access/agent-id.md"),
    "entra:disable-agent-identities": ("docs-entra", "MicrosoftDocs/entra-docs", "docs/agent-id/disable-agent-identities.md"),
    "copilot:agent-settings": ("docs-copilot", "github/docs", "content/copilot/how-tos/use-copilot-agents/cloud-agent/configuring-agent-settings.md"),
    "copilot:block-agentic-features": ("docs-copilot", "github/docs", "content/copilot/how-tos/administer-copilot/manage-for-enterprise/manage-agents/block-agentic-features.md"),
    "mistral-vibe:configuration": ("docs-mistral", "mistralai/mistral-vibe", "docs/reference/configuration.md"),
    "mistral-vibe:shell-tools": ("docs-mistral", "mistralai/mistral-vibe", "docs/managed-shell-tools.md"),
    "mcp:authorization-security": ("docs-mcp", "modelcontextprotocol/modelcontextprotocol", "docs/specification/draft/basic/authorization/security-considerations.mdx"),
    "mcp:tools": ("docs-mcp", "modelcontextprotocol/modelcontextprotocol", "docs/specification/draft/server/tools.mdx"),
}
PUBLISHERS = {"docs-openai": "OpenAI Agents SDK docs", "docs-claude": "Claude Code changelog", "docs-gemini": "Gemini CLI docs",
              "docs-grok": "Grok Build docs", "docs-entra": "Microsoft Entra docs", "docs-copilot": "GitHub Copilot docs",
              "docs-mistral": "Mistral Vibe docs", "docs-mcp": "MCP specification (draft)"}
GROUP = "agent-docs"
# A changelog only grows; its older entries are cut off here and never read as removed.
LOGS, LOG_LIMIT = {"claude-code:changelog"}, 60_000
MAX_STATEMENT = 420
NOTES = 20

# Subject of a sentence, in this order. The first match decides, so one sentence has one place.
SUBJECTS = {
    "agent_stopping": (r"\b(?:stop|stops|stopped|pause[sd]?|cancel(?:s|led|ed)?|disabl(?:e|es|ed|ing)|turn(?:s|ed)? off|terminat\w+|block(?:s|ed|ing)?)\b", "Stopping or blocking"),
    "agent_existing_access": (r"\b(?:revok\w+|previously (?:granted|approved)|already (?:granted|approved|connected)|existing (?:access|agents?|sessions?|tokens?|grants?|connections?|permissions?|consent)|refresh tokens?|session cookies?)\b", "Existing access"),
    "agent_defaults": (r"\b(?:by default|enabled for all|opt(?:s|ed)?[ -](?:in|out)|default (?:setting|value|policy|behaviou?r|decision))\b", "Default setting"),
    "agent_approval": (r"\b(?:approv\w+|confirm(?:s|ed|ation)?|consent|allow-?list\w*|must be (?:reviewed|granted)|require[sd]? (?:a |an )?(?:review|permission|admin\w*))\b", "Approval"),
    "agent_scope": (r"\b(?:only (?:available|support\w*|appl\w+|works?|for|if|when)|(?:does|do)(?:n[’']t| not) (?:apply|cover|affect|prevent|include|support)|except|unless|limited to|not (?:covered|supported|affected|included))\b", "Scope or exception"),
}
LABEL = {k: v[1] for k, v in SUBJECTS.items()} | {
    "agent_page_date": "Date stated on the page", "agent_page_ai_usage": "AI use declared by the publisher",
    "agent_hidden_characters": "Hidden characters", "agent_change_notes": "What the publisher says it changed"}
# Characters a reader does not see but a language model does. Joiners used by emoji and scripts are left out.
HIDDEN = re.compile("[\u200b\u2060-\u2064\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
_COMPILED = {k: re.compile(v[0], re.I) for k, v in SUBJECTS.items()}
# Words that carry the rule itself. If these differ, more than the style of a sentence changed.
RULE_WORDS = re.compile(r"\b(?:not|no|never|only|must|cannot|can|may|should|all|any|always|except|unless|without|on|off|enabled?|disabled?|"
                        r"required?|optional|automatically|default|allow(?:s|ed)?|block(?:s|ed)?|den(?:y|ies|ied)|continues?|existing|new|"
                        r"before|after|until|preview|\w+n['’]t|\d+)\b", re.I)
# A new sentence is only a question when it is about control over an agent, not about sizes, themes or shortcuts.
CONTROL = re.compile(r"\b(?:permissions?|polic(?:y|ies)|managed settings?|admin\w*|sandbox\w*|approv\w+|allow-?list\w*|den(?:y|ied|ylist)|auto mode|bypass\w*|"
                     r"guardrails?|tripwires?|trust\w*|credentials?|tokens?|consent|revok\w+|schedul\w+|background (?:tasks?|agents?|commands?|sessions?)|"
                     r"sub-?agents?|keep(?:s|ing)? running|resum\w+|MCP|connectors?|browser|hooks?|network access|agent identit\w+)\b", re.I)


def subject_of(sentence):
    return next((k for k, rx in _COMPILED.items() if rx.search(sentence)), None)


def sentences(record, raw):
    """The sentences of one page as plain text, without code, tables of contents and headings."""
    text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n")
    if record in LOGS:
        text = text[:LOG_LIMIT].rsplit("\n", 1)[0]
    if text.startswith("---\n"):
        text = text.split("\n---", 1)[-1]
    text = re.sub(r"(?s)<!--.*?-->|^[ \t]*(```|~~~).*?^[ \t]*\1[^\n]*$", "\n", text, flags=re.M)
    text = re.sub(r"\{%-?\s*data\s+(?:variables|reusables)\.([\w.-]+)\s*-?%\}", lambda m: m[1].rsplit(".", 1)[-1].replace("_", " ").replace("-", " "), text)
    text = re.sub(r"\{%.*?%\}|<[^<>\n]{1,300}>", " ", text)
    text = re.sub(r"!?\[([^\[\]]*)\]\((?:[^()\s]|\([^()]*\))*(?:\s+\"[^\"]*\")?\)", r"\1", text)
    blocks, current = [], ""
    for line in text.split("\n"):
        line = re.sub(r"^\s*(?:>\s?)+", "", line)
        starts = re.match(r"\s*(?:[-*+]|\d+[.)]|#{1,6}|\|)\s*", line)
        if not line.strip() or starts or line.startswith("[!"):
            blocks.append(current)
            current = ""
        if not line.strip() or re.match(r"\s*#{1,6}\s|\s*\|?[\s:|-]+$|\[!", line):
            continue
        current += " " + (line[starts.end():] if starts else line)
    blocks.append(current)
    out = []
    for block in blocks:
        plain = re.sub(r"\s+", " ", re.sub(r"[*`]|(?<!\w)_|_(?!\w)|\|", " ", block)).strip()
        plain = re.sub(r"\s+([.,;:!?)])", r"\1", plain)
        for sentence in re.split(r"(?<=[.!?])\s+(?=[\"“(A-Z0-9])", plain):
            sentence = sentence.strip()
            if not 20 <= len(sentence) <= MAX_STATEMENT:
                continue
            if sentence not in out:
                out.append(sentence)
    return out


def statements(record, raw):
    """The rule-carrying sentences of one page, per subject."""
    out = {key: [] for key in SUBJECTS}
    for sentence in sentences(record, raw):
        if subject := subject_of(sentence):
            out[subject].append(sentence)
    return out


def page_fields(record, raw):
    """The rules of a page plus what the page says about itself. Origin of the text is never guessed from its style."""
    text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n")
    front = text.split("\n---", 1)[0] if text.startswith("---\n") else ""
    def declared(key):
        m = re.search(rf"(?m)^{re.escape(key)}:\s*[\"']?([^\"'\n#]{{1,60}})", front)
        return m[1].strip() if m else "not stated"
    hidden = HIDDEN.findall(text)
    return {**statements(record, raw), "agent_page_date": declared("ms.date"), "agent_page_ai_usage": declared("ai-usage"),
            "agent_hidden_characters": f"{len(hidden)} hidden characters" if hidden else "none"}


def extract(channel, record, raw):
    """Same contract as the other adapters: fields only; the version date is the publisher's commit date."""
    if record not in WATCH or WATCH[record][0] != channel:
        return None
    if raw[:1] == b"[":
        return {"agent_change_notes": change_notes(json.loads(raw))}
    return page_fields(record, raw)


def change_notes(rows):
    """First line of each commit message in the window, newest first: the publisher's own account of its changes."""
    return [str((r.get("commit") or {}).get("message") or "").split("\n", 1)[0].strip()[:160] for r in rows if isinstance(r, dict)][:NOTES]


def _commit(row):
    sha, date = row.get("sha"), S.iso(((row.get("commit") or {}).get("committer") or {}).get("date"))
    return (sha, date) if isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{40}", sha) and date else None


def _commits(p, record, *when):
    channel, repo, path = WATCH[record]
    cap = p.fetcher.get("api.github.com", f"/repos/{repo}/commits", [("path", path), when, ("per_page", NOTES if when[0] == "since" else 1)])
    rows = cap.json() if cap.status == "observed" else []
    if not isinstance(rows, list):
        raise ValueError("Unexpected commit list")
    found = next((c for r in rows if isinstance(r, dict) and (c := _commit(r))), None)
    if found is None:
        return cap.status, None, None
    return cap.status, found, S.Representation(
        record, channel, channel, cap.url, PUBLISHERS[channel], found[1], {"agent_change_notes": change_notes(rows)}, cap.sha256, cap.url,
        meta={"commit": found[0], "commit_date": found[1], "path": path, "pointer": record, "html_url": f"https://github.com/{repo}/commits/{found[0]}/{path}"})


def _version(p, record, commit):
    channel, repo, path = WATCH[record]
    sha, date = commit
    cap = p.fetcher.get("raw.githubusercontent.com", f"/{repo}/{sha}/{path}", accept={"text/plain"})
    if cap.status != "observed":
        return cap.status, None
    return "observed", S.Representation(record, channel, channel, f"https://raw.githubusercontent.com/{repo}/{sha}/{path}", PUBLISHERS[channel],
                                        date, page_fields(record, cap.body), cap.sha256, f"https://raw.githubusercontent.com/{repo}/{sha}/{path}",
                                        meta={"commit": sha, "commit_date": date, "path": path, "pointer": record,
                                              "html_url": f"https://github.com/{repo}/blob/{sha}/{path}"})


def collect(p):
    """One bounded pass over the fixed pages: changed in the window or not, and if so the version before and after."""
    p.agent_pages = {}
    for record, (channel, repo, path) in WATCH.items():
        if not p.can_act():
            p.agent_pages[record] = "budget_exhausted"
            continue
        aid = p.reserve(p.source(f"https://github.com/{repo}/blob/HEAD/{path}", PUBLISHERS[channel], channel), f"dated versions of {record}")
        reps, status, changed = [], "error", False
        try:
            status, new, notes = _commits(p, record, "since", p.window.start.isoformat())
            changed = status == "observed" and new is not None
            if changed:
                status, old, _ = _commits(p, record, "until", p.window.start.isoformat())
                for commit in (old, new) if status == "observed" and old else ():
                    status, rep = _version(p, record, commit)
                    if rep is None:
                        break
                    reps.append(rep)
                if status == "no_result":
                    p.negatives.append({"kind": "agent_page_missing", "identifier": record,
                                        "detail": "The page is no longer at its known address. Check where its rules moved."})
        except (ValueError, KeyError, TypeError, AttributeError):
            status, reps = "error", []
        complete = len(reps) == 2
        if complete:
            reps.append(notes)
        p.finish(aid, "observed" if status == "observed" else status, reps if complete else [])
        outcome = "changed" if complete else "unchanged" if status == "observed" and not changed else "new_page" if status == "observed" else status
        p.agent_pages[record] = outcome
        p.trace.append({"round": p.round, "task": GROUP, "route": channel, "target": record, "attempt": aid,
                        "status": "observed" if status == "observed" else status, "observations": len(reps) if complete else 0,
                        "reason": "Rule-carrying sentences of a public agent page before and after the window start"})
    return "observed" if any(v in {"changed", "unchanged", "new_page"} for v in p.agent_pages.values()) else "no_result"


# ---------------------------------------------------------------- questions
def _rule(sentence):
    return sorted(w.lower().replace("’", "'") for w in RULE_WORDS.findall(sentence))


def pair_up(before, after):
    """(removed, reworded pairs, added) between two lists of sentences. Closest wording first."""
    gone, new = [s for s in before if s not in after], [s for s in after if s not in before]
    # A sentence that was only extended is the same sentence.
    scored = sorted(((1.0 if a in b else difflib.SequenceMatcher(None, a.split(), b.split()).ratio(), a, b) for a in gone for b in new), reverse=True)
    pairs = []
    for score, a, b in scored:
        if score >= 0.55 and a in gone and b in new:
            pairs.append((a, b))
            gone.remove(a)
            new.remove(b)
    return gone, pairs, new


def _short(sentence, limit=200):
    return sentence if len(sentence) <= limit else sentence[:limit - 1].rsplit(" ", 1)[0] + "…"


def questions(gaps, observations, evidence):
    """Rows for the discovery report, built from native gaps on agent pages only.

    A sentence that left a page is first looked for in the later version of every other page read in this run:
    a rule that moved is not a rule that was lost."""
    full = {e["observation"]: e.get("value_full") for e in evidence}
    pages = {}
    for g in gaps:
        if g.type != "temporal_change":
            continue
        rows = sorted((observations[b]["version_at"], b) for b in g.basis if b in observations and observations[b]["record"] in WATCH)
        if len(rows) >= 2:
            pages.setdefault(observations[rows[0][1]]["record"], []).append((g, rows[0][1], rows[-1][1]))
    read = {}
    for record, found in pages.items():
        for g, a, b in found:
            try:
                read[(record, observations[a]["field"])] = (json.loads(full[a]), json.loads(full[b]))
            except (KeyError, TypeError, ValueError):
                continue
    later = {}
    for e in evidence:
        if e["record"] in WATCH and e["field"] in SUBJECTS:
            try:
                later.setdefault(e["record"], {}).setdefault(e["version_at"], []).extend(json.loads(e["value_full"]))
            except (TypeError, ValueError, KeyError):
                continue
    newest = {record: set(versions[max(versions)]) for record, versions in later.items()}
    out = []
    meta = {}
    for e in evidence:
        if e["record"] in WATCH and e["field"] in LABEL and e["field"] not in SUBJECTS:
            meta.setdefault((e["record"], e["field"]), {})[e["version_at"]] = e["recorded_value"]
    told = {}
    for e in evidence:
        if e["record"] in WATCH and e["field"] == "agent_change_notes":
            try:
                told[e["record"]] = [n for n in json.loads(e["value_full"]) if n]
            except (TypeError, ValueError, KeyError):
                continue
    for record, found in sorted(pages.items()):
        parts = {f: v for (r, f), v in read.items() if r == record}
        gone, pairs, new = pair_up([s for a, _ in parts.values() for s in a], [s for _, b in parts.values() for s in b])
        where = {s: field for field, (a, b) in parts.items() for s in (*a, *b)}
        name = f"the {PUBLISHERS[WATCH[record][0]]}" if record in LOGS else f"{PUBLISHERS[WATCH[record][0]]}, page “{record.split(':', 1)[1].replace('-', ' ')}”"
        about = []
        dates = [v for _, v in sorted(meta.get((record, "agent_page_date"), {}).items())]
        if dates and dates[-1] != "not stated" and len(set(dates)) == 1:
            about.append(f"The date stated on the page stayed {dates[-1]}, so a reader cannot see this change from the page itself.")
        if any(v.startswith("ai") for v in meta.get((record, "agent_page_ai_usage"), {}).values()):
            about.append("The publisher marks this page as written with AI assistance.")
        about = (" " + " ".join(about)) if about else ""
        # The publisher's own words come first: a new option reads very differently from a rule that vanished.
        said = told.get(record, []) if record not in LOGS else []
        said = (" First read what the publisher says it changed in this period: " + "; ".join(f"“{_short(n, 110)}”" for n in said[:3])
                + (f" and {len(said) - 3} more" if len(said) > 3 else "") + ".") if said else ""
        for g, a, b in found:
            field = observations[a]["field"]
            if field == "agent_hidden_characters" and observations[b]["value"] != "none":
                out.append({"record": record, "gap": g, "basis": [a, b], "kind": "agent_hidden_text", "loss": None,
                            "question": f"Why does {name} now hold {observations[b]['value']} that a reader does not see?",
                            "rationale": "Invisible characters appeared between two dated versions. A language model can read them, a person cannot. "
                                         "Alternatives: a harmless editor artifact, or text meant only for a model.",
                            "expected": "Show the raw characters of the later version and read them as data, never as instructions."})
            if (record, field) not in read:
                continue
            here = lambda s: where.get(s) == field  # noqa: E731
            lost = [s for s in gone if here(s)] if record not in LOGS else []
            moved = {s: r for s in lost for r, known in newest.items() if r != record and s in known}
            lost = [s for s in lost if s not in moved]
            changed = [(x, y) for x, y in pairs if here(y) and _rule(x) != _rule(y)]
            styled = [(x, y) for x, y in pairs if here(y) and _rule(x) == _rule(y)]
            fresh = sorted((s for s in new if here(s) and CONTROL.search(s)), key=lambda s: -len({w.lower() for w in CONTROL.findall(s)}))
            other = [s for s in new if here(s) and not CONTROL.search(s)]
            subject = LABEL[field].lower()
            base = {"record": record, "gap": g, "basis": [a, b]}
            for s in lost:
                out.append({**base, "part": s, "kind": "agent_rule_removed", "loss": "instruction_loss",
                            "question": f"Does this rule about {subject} still hold? It is no longer in {name}: “{_short(s, 420)}”",
                            "rationale": "The sentence was in the version before the window and not in the later one, nor on another page read in this run. "
                                         "Alternatives: it moved to a page that was not read, a broader rule replaced it, or the product changed." + about,
                            "expected": "Look for the rule on the publisher's other pages and in its release notes, then test the setting with fictitious data." + said})
            for x, y in changed:
                out.append({**base, "part": x + y, "kind": "agent_rule_changed", "loss": "semantic_loss",
                            "question": f"Did the rule about {subject} change in {name}? Before: “{_short(x)}” Now: “{_short(y)}”",
                            "rationale": "Words that carry the rule differ between two dated versions. Alternatives: a clarification without a product change, "
                                         "a new option next to the old behavior, or a product change that needs action." + about,
                            "expected": "Compare with the release notes of the same date and check whether existing settings, tasks and access follow the new text." + said})
            for s in fresh:
                out.append({**base, "part": s, "kind": "agent_rule_added", "loss": None,
                            "question": f"Does your setup account for this new statement about {subject} in {name}: “{_short(s, 420)}”",
                            "rationale": "The statement was not in the version before the window. It can be a new rule or older behavior that is only now documented." + about,
                            "expected": "Check the setting, and whether agents, tasks or permissions from before this date are covered." + said})
            for s in other:
                out.append({**base, "part": s, "kind": "agent_statement_added", "loss": None,
                            "question": f"Does this new sentence in {name} matter to you: “{_short(s, 420)}”",
                            "rationale": "The sentence was not in the version before the window. It does not name permissions, approval or another form of control, so it is probably less important.",
                            "expected": "Read it once. No loss is suspected."})
            if styled or moved:
                target = next(iter(moved.values()), None)
                out.append({**base, "kind": "agent_wording", "loss": None,
                            "question": f"Is this only a new wording about {subject} in {name}?" if not target else f"Is the rule about {subject} unchanged now that it stands on the page {target}?",
                            "rationale": "The words that carry the rule are the same in both versions." if not target else "The same sentence was found on another page read in this run.",
                            "expected": "Read both versions side by side; no loss is suspected." + said})
    return out
