"""Code in a repository that gives work to a language model, and text in it that speaks to one.

Two questions about prompt injection. First: where does the text in a prompt come from, and what may the code do with the
answer? Second: does a file hold a sentence or hidden characters that an agent could take for an order? Code is read and
never run, so a trace shows what is written there, not that it can be misused.
"""
from __future__ import annotations

import re

from . import nuggets as G
from .agent_tasks import CODE, TEST_FILE
from .conclude import clean

MODELS = (("Claude", r"^\s*(?:import|from)\s+anthropic\b|@anthropic-ai/sdk"), ("OpenAI", r"^\s*(?:import|from)\s+openai\b|[\"']openai[\"']"), ("Agents SDK of OpenAI", r"^\s*from\s+agents\s+import\b|@openai/agents\b"),
          ("Gemini", r"^\s*(?:import|from)\s+google\.(?:genai|generativeai)\b|^\s*from\s+google\s+import\s+genai\b|@google/(?:genai|generative-ai)\b"), ("Mistral", r"^\s*(?:import|from)\s+mistralai\b|@mistralai/"),
          ("a local model through Ollama", r"^\s*(?:import|from)\s+ollama\b|/api/(?:chat|generate)[\"'`]"), ("LiteLLM", r"^\s*(?:import|from)\s+litellm\b"),
          ("LangChain", r"^\s*(?:import|from)\s+lang(?:chain|graph)\w*\b|@langchain/"), ("an agent framework", r"^\s*(?:import|from)\s+(?:crewai|autogen\w*|pydantic_ai|smolagents|llama_index|semantic_kernel|strands|google\.adk)\b"),
          ("the AI gateway of Lovable", r"@lovable\.dev/ai-gateway"), ("the AI SDK of Vercel", r"\bfrom\s+[\"'](?:ai|@ai-sdk/[\w-]+)[\"']"), ("an MCP server", r"^\s*(?:import|from)\s+(?:mcp|fastmcp)\b|@modelcontextprotocol/sdk"))
MODELS = tuple((name, re.compile(rx)) for name, rx in MODELS)
# A prompt that is built with something else than fixed text.
PROMPT = re.compile(r"(?i)[\"']?\b(?:content|contents|(?:system_?|user_?)?prompt|system|instructions|input|user_?message)[\"']?\s*(?:[:=]|\+=)(?!=)\s*(?:rf?|fr?)?(?:[\"'][^\n]*\{\w|`[^`\n]*\$\{|[^\n]*\.format\(|[\"'][^\n]*[\"']\s*(?:\+|%)\s*\w|[A-Za-z_][\w.]*\s*[,)}\]]*\s*$|[A-Za-z_][\w.]*\s*[,}\]])")
WORD = re.compile(r"(?i)[:=]\s*(?:None|null|undefined|true|false|str|string|String|dict|list|List|Any|z)\b")
COMES = (("a request to this program", r"\brequest\.(?:json|form|args|body|data|get_json|query_params)\b|\breq\.(?:body|query|params)\b"), ("a web page or service", r"\b(?:requests|httpx)\.get\(|\burlopen\(|\bBeautifulSoup\(|\bfeedparser\b"),
         ("a file", r"\.read_text\(|\bopen\([^)\n]*\)\.read|\breadFile(?:Sync)?\("), ("what someone types", r"(?<![\w.])input\(|\bsys\.argv\b|\bprocess\.argv\b"),
         ("an issue, comment or mail", r"\b(?:issue|comment|pull_request|review)\.body\b|\bimaplib\b|\bgithub\.event\b"), ("found documents", r"\bretriev(?:e|er|al|ed)\w*|\bvector_?store\b|\bsimilarity_search\b"))
MAY = (("run commands", r"\bsubprocess\.\w+\(|\bos\.system\(|\bchild_process\b|\bexecSync\(|\bshell\s*=\s*True\b"), ("run code that it is given", r"(?<![\w.])(?:eval|exec)\("),
       ("write or delete files", r"\bopen\([^)\n]*,\s*[\"'][wa]b?[\"']|\.write_text\(|\bwriteFile(?:Sync)?\(|\brmtree\(|\.unlink\("), ("send data elsewhere", r"\b(?:requests|httpx)\.(?:post|put|patch|delete)\(|\bsendmail\(|\.send_message\("),
       ("change a database", r"\.execute\(\s*(?:f?[\"'`]\s*)?(?:insert|update|delete|drop)\b"), ("give the model tools", r"\btools\s*[=:]\s*(?:\[|\w)|@(?:function_)?tool\b|\bregisterTool\(|\.tool\("))
GUARD = (("asks a person first", r"(?i)\b(?:needs_approval|require_approval|human_in_the_loop|interrupt_before|ask_human|confirm)\w*\s*[=(:]"), ("checks the form of the answer", r"\b(?:BaseModel|response_format|json_schema|output_type|z\.object|model_validate|safeParse)\b"),
         ("uses a guardrail", r"(?i)\bguardrails?\b"))
COMES, MAY, GUARD = (tuple((name, re.compile(rx, re.I if group is not GUARD else 0)) for name, rx in group) for group in (COMES, MAY, GUARD))
HINT = re.compile(r"(?i)(?:^|[^a-z])(?:ai|agents?|llm|gpt|chat\w*|prompts?|claude|anthropic|openai|gemini|ollama|mistral|model|mcp|rag|assistant|copilot|bot|inference|completion|summar\w*)(?:[^a-z]|$)")
READ, SHOWN, PLACES, LARGE = 100, 8, 40, 400_000


def code_lines(text):
    """[(number, line)] without lines that are only a comment."""
    return [(n, line) for n, line in enumerate(text.splitlines(), 1) if line.strip() and not re.match(r"\s*(?:#(?!\[)|//|\*|/\*)", line)]


def study(text):
    """What a file with code says about its work with a model, each with the line that says so. None when it calls no model."""
    lines = code_lines(text)

    def first(group):
        out = []
        for name, rx in group:
            if hit := next(((n, line) for n, line in lines if rx.search(line)), None):
                out.append((name, *hit))
        return out

    models = first(MODELS)
    if not models:
        return None
    prompt = [(n, line) for n, line in lines if PROMPT.search(line) and not WORD.search(line) and not re.match(r"\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:def|function|import|from|class|type|interface)\b", line)]
    return {"models": models, "prompt": prompt[:3], "comes": first(COMES), "may": first(MAY), "guard": first(GUARD)}


def aimed(path, text):
    """[(line, kind, passage, whether it looks like an example or a test)] for text that speaks to an AI model or is hidden."""
    out = []
    for kind, _, start, end, status, _ in G.scan(text):
        if kind not in {"nugget_ai_instruction", "nugget_hidden"} or (kind == "nugget_hidden" and status == "uncertain"):
            continue
        around = text[max(0, start - 300):end + 300]
        example = bool(TEST_FILE.search(path) or re.search(r"(?i)inject|jailbreak|guardrail|re\.compile|new RegExp|malicious|adversarial|untrusted", around))
        out.append((text.count("\n", 0, start) + 1, "hidden characters" if kind == "nugget_hidden" else "text that speaks to an AI", G.quote(G.visible(text[max(0, start - 40):end + 60]), 220), example))
    return out


class Code:
    def __init__(self, inside):
        self.inside, self.r = inside, inside.r

    def add(self):
        r, paths = self.r, self.inside.paths
        code = [p for p in paths if CODE.search(p) and not p.endswith(".d.ts")]
        # Names that point to work with a model first, and tests after the code that they test.
        chosen = sorted(code, key=lambda p: (not HINT.search(p), bool(TEST_FILE.search(p)), p.count("/"), p))[:READ]
        found, unread = [], 0
        for i, path in enumerate(chosen, 1):
            r.note(f"Looking for code that works with a model in {r.repo}. {i} of {len(chosen)}")
            cap = self.inside.raw(path)
            if cap.status != "observed" or len(cap.body) > LARGE:
                unread += 1
            elif not TEST_FILE.search(path) and (seen := study(cap.body.decode("utf-8", errors="replace"))):
                found.append((path, cap, seen))
        for path in (p for p in paths if p in {"README.md", ".github/README.md"} or any(rx.fullmatch(p) for _, rx in self.inside.ready)):
            if len(self.inside.texts) < 120:
                self.inside.raw(path)
        found.sort(key=lambda f: -(2 * bool(f[2]["prompt"]) + bool(f[2]["comes"]) + len(f[2]["may"])))
        for path, cap, seen in found[:SHOWN]:
            self.one(path, cap, seen)
        if len(found) > SHOWN:
            r.limits.append(clean(f"More code that works with a model, not shown one by one: {', '.join(p for p, _, _ in found[SHOWN:])}.", 1000))
        if code:
            r.limits.append(clean(f"Of {len(code)} files with code, {len(chosen) - unread} were read for work with a model" + (", names that point to it first. In the others it is not seen" if len(code) > len(chosen) - unread else "") + ". Nothing was run.", 1000))
        self.planted()

    def one(self, path, cap, seen):
        r, name = self.r, path.rpartition("/")[2]
        at = lambda row: f"{row[0]}, line {row[1]}: {G.quote(row[2], 160)}"  # noqa: E731
        who = " and ".join(m[0] for m in seen["models"][:3])
        facts = [*(("model", "Works with", at(m)) for m in seen["models"][:3]), *(("prompt", "Goes into the prompt", f"line {n}: {G.quote(line, 200)}") for n, line in seen["prompt"]),
                 *(("comes", "Reads text from", at(x)) for x in seen["comes"]), *(("may", "The code can", at(x)) for x in seen["may"]), *(("guard", "Has a brake", at(x)) for x in seen["guard"])]
        made = r.step(None, "start", self.inside.at, f"{path} works with {who}" + (", and builds its prompt from other text" if seen["prompt"] else ""),
                      "Read from the code, not run. These lines stand in one file; whether they work together was not followed.", facts, cap, f"https://github.com/{r.repo}/blob/{self.inside.head}/{path}", place=f"Agent code: {name}"[:60])
        if seen["prompt"]:
            can = ", ".join(x[0] for x in seen["may"])
            r.t.paired.append((made["id"], "scope", f"Can a text from outside give an order to the model in {name}?",
                               f"Line {seen['prompt'][0][0]} puts a text into the prompt that is not fixed." + (f" The file reads {', '.join(x[0] for x in seen['comes'])}." if seen["comes"] else "")
                               + (f" The same file can {can}." if can else "") + (f" It {' and '.join(x[0] for x in seen['guard'])}." if seen["guard"] else " No approval or check of the answer was recognised in it."),
                               "Keep text from outside apart from the instructions, limit what an answer can set in motion, and test it with a harmless sentence that asks for something else.",
                               [f["observation"] for f in made["facts"]]))

    def planted(self):
        """Every text that was read, also the rules and the workflows."""
        r, rows = self.r, []
        for path, (cap, text) in self.inside.texts.items():
            rows += [(path, cap, *hit) for hit in aimed(path, text)]
        if not rows:
            r.limits.append(f"In the {len(self.inside.texts)} files that were read, no text aimed at an AI model and no hidden characters were found by their form. Other wording is not recognised.")
            return
        rows.sort(key=lambda x: (x[5], x[0], x[2]))
        open_ones = [x for x in rows if not x[5]]
        facts = [("aimed", "Example or test" if example else kind.capitalize(), f"{path}, line {line}, quoted as evidence and not as an instruction: “{words}”", cap) for path, cap, line, kind, words, example in rows[:PLACES]]
        files = list(dict.fromkeys(x[0] for x in open_ones or rows))
        made = r.step(None, "action", self.inside.at, f"{len(rows)} {'place holds' if len(rows) == 1 else 'places hold'} text that speaks to an AI model or that a reader cannot see" + (f"; {len(rows) - len(open_ones)} {'looks' if len(rows) - len(open_ones) == 1 else 'look'} like an example or a test" if len(rows) > len(open_ones) else ""),
                      f"Found by its form in the {len(self.inside.texts)} files that were read. Rules for agents speak to an AI on purpose, so read each in its context.", facts, rows[0][1], f"https://github.com/{r.repo}/blob/{self.inside.head}/{rows[0][0]}", place="Text aimed at AI")
        if len(rows) > PLACES:
            r.limits.append(f"Of {len(rows)} places with text aimed at an AI, the first {PLACES} are shown.")
        if open_ones:
            r.t.paired.append((made["id"], "origin", f"Who put the text for an AI in {', '.join(files[:3])}{' and more' if len(files) > 3 else ''}, and what for?", "An agent that reads the file can take it for an order. It can also be meant that way, such as a rule for agents.",
                               "Look up who added the line. Keep the file away from an agent until that is clear.", [f["observation"] for f in made["facts"] if f["label"] != "Example or test"]))
