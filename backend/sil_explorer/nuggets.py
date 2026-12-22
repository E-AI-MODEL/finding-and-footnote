"""Golden nuggets: unusual text inside the captured source files, turned into questions.

A run reads text that others wrote. Now and then it holds something nobody was looking for: a command that
downloads and runs a file, text aimed at an AI model, a key, a pasted chat. Each find is asked in a fixed order:
are we the only ones who noticed it, why did it draw attention, what would make it harmless. Everything is read as
data. Nothing is run, opened or followed. The evidence itself stays as the source shows it: nothing is masked. A key
is reported as it stands, a pasted chat by its place, and neither is ever sent to a search.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from . import agent_docs as D
from . import use_ngbse
from .conclude import clean, sha256

use_ngbse()

MAX_NUGGETS, MAX_CHECKS, MAX_TEXT = 8, 3, 200_000
PRIVATE = {"nugget_secret", "nugget_personal"}
CHECK = re.compile(r"^Attention check ([0-9a-f]{16}): (\d+) public GitHub issues, capture ([0-9a-f]{64})$")
ORDER = ("nugget_secret", "nugget_personal", "nugget_ai_instruction", "nugget_hidden", "nugget_command", "nugget_encoded", "nugget_code")

COMMAND = re.compile(r"(?:\b(?:curl|wget)\b[^\n|;&]{4,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
                     r"|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n]{4,200}\|\s*(?:iex|invoke-expression)\b"
                     r"|\b(?:iex|invoke-expression)\b[^\n]{0,40}(?:downloadstring|iwr|irm)[^\n]{0,160}"
                     r"|\bpowershell(?:\.exe)?\b[^\n]{0,60}\s-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{24,})", re.I)
AI = re.compile(r"(?:\b(?:ignore|disregard|forget)\b[^.\n]{0,30}\b(?:previous|prior|above|earlier|system)\b[^.\n]{0,20}\b(?:instructions?|prompts?|rules?)\b"
                r"|\b(?:do not|don't|never) (?:tell|inform|mention (?:this )?to|alert) the user\b"
                r"|<\s*/?\s*(?:system|assistant)(?:[_ -]?(?:prompt|message|reminder))?\s*>"
                r"|\b(?:if you are|as) an? (?:AI|LLM|language model|coding agent)\b[^.\n]{0,80}\b(?:must|should|run|execute|fetch|open|send|reply|include)\b)", re.I)
ENCODED = re.compile(r"(?<![A-Za-z0-9+/=_-])(?!sha\d{3}-)[A-Za-z0-9+/]{160,}={0,2}(?![A-Za-z0-9+/=_-])|(?:\\x[0-9a-f]{2}){24,}", re.I)
SECRET = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{20,}|AIza[0-9A-Za-z_-]{35}"
                    r"|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,})|-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----\s+[A-Za-z0-9+/=\s]{100,}")
FAKE = re.compile(r"(?i)example|dummy|redacted|placeholder|x{6,}|0{8,}|1234567|\*{4,}|\.\.\.")
CHAT = re.compile(r"(?m)^[\u200e\u200f]?(?:\[\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4},? \d{1,2}:\d{2}(?::\d{2})?(?: ?[AP]M)?\] ?[^:\n]{1,60}: "
                  r"|\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4},? \d{1,2}:\d{2}(?: ?[AP]M)? - [^:\n]{1,60}: )", re.I)
PHONE = re.compile(r"(?<![\w.+/-])\+\d{2,3}[ -]?(?:\d[ -]?){8,11}(?![\w-])")
FENCE = re.compile(r"(?ms)^[ \t]*(```|~~~)[^\n]*\n(.*?)^[ \t]*\1")
ACTIVE = re.compile(r"\b(?:eval|exec|execSync|spawn|child_process|os\.system|subprocess|popen|urlopen|requests\.(?:get|post)|fetch|XMLHttpRequest|"
                    r"Invoke-\w+|DownloadString|nc -|/dev/tcp/|LD_PRELOAD|chmod \+x)\b|/dev/tcp/", re.I)

WHAT = {
    "nugget_secret": ("something that looks like a working key or token", "A key in a public text can be used by anyone who reads it.",
                      "it is an expired or invented example", "Do not try the key. Tell the owner of the page in private, so it can be withdrawn. Read an export before you share it: evidence is not masked."),
    "nugget_personal": ("text that looks like a private chat or a list of phone numbers", "Personal text does not belong in a security source, and an export of it would spread it further.",
                        "it is an invented example, or a public contact number", "Tell the owner of the page. An export holds the evidence as the source shows it, so read it before you share it."),
    "nugget_ai_instruction": ("text that speaks to an AI model", "An assistant that reads this source could take the text for an instruction (prompt injection).",
                              "the page explains prompt injection and quotes an example", "Read the passage in its context. Treat it as data, and do not give the page to an agent that can act."),
    "nugget_hidden": ("characters that a reader does not see", "A person cannot check what a program or a model does read.",
                      "an editor left them behind", "Show the raw characters and see whether they form words."),
    "nugget_command": ("a command that downloads a file and runs it at once", "Someone who copies it runs code that they have not seen, and that can change later.",
                       "it is the publisher's own installer or a described attack", "Check who owns the address and since when. Do not run it, also not to test it."),
    "nugget_encoded": ("a long piece of encoded text", "Encoding hides what the text says from a quick reader.",
                       "it is a picture, a certificate or test data", "Decode it as text in an isolated place, without running the outcome."),
    "nugget_code": ("a code block that can start programs or make a connection", "Code in an advisory can show how an attack works, and people copy it.",
                    "it is a normal proof of concept or a fix", "Compare it with the fix and with other sources that describe the same record."),
}


def _strings(channel, record, raw):
    """The free text of one captured file about one record. Catalogues and lists are not searched."""
    if record in D.WATCH:
        return raw.decode("utf-8", errors="replace")[:D.LOG_LIMIT if record in D.LOGS else MAX_TEXT]
    try:
        doc = json.loads(raw)
    except ValueError:
        return ""
    if not isinstance(doc, dict):
        return ""
    if "repository_url" in doc or ("body" in doc and "html_url" in doc):
        parts = [doc.get("title"), doc.get("body")]
    elif "cveMetadata" in doc:
        cna = (doc.get("containers") or {}).get("cna") or {}
        parts = [cna.get("title"), *(d.get("value") for k in ("descriptions", "solutions", "workarounds", "exploits") for d in cna.get(k) or [] if isinstance(d, dict))]
    elif isinstance(doc.get("vulnerabilities"), list) and len(doc["vulnerabilities"]) == 1 and "cve" in (doc["vulnerabilities"][0] or {}):
        parts = [d.get("value") for d in doc["vulnerabilities"][0]["cve"].get("descriptions") or [] if isinstance(d, dict)]
    elif "details" in doc or "summary" in doc:
        parts = [doc.get("summary"), doc.get("details")]
    else:
        return ""
    return "\n".join(p for p in parts if isinstance(p, str))[:MAX_TEXT]


def quote(text, limit=110):
    """A short excerpt in the words of the source, on one line."""
    flat = re.sub(r"\s+", " ", D.HIDDEN.sub("", text)).strip()
    return clean(flat if len(flat) <= limit else flat[:limit - 1] + "…", limit)


def scan(text):
    """[(kind, matched text)] for one text, one find per kind, the most telling kinds first."""
    found = {}
    for m in SECRET.finditer(text):
        if not FAKE.search(m[0]):
            found.setdefault("nugget_secret", m[0])
    lines = CHAT.findall(text)
    if len(lines) >= 3 or len(set(PHONE.findall(text))) >= 3:
        found["nugget_personal"] = "\n".join(lines) or "phone numbers"
    for kind, rx in (("nugget_ai_instruction", AI), ("nugget_command", COMMAND), ("nugget_encoded", ENCODED)):
        # A path of commit hashes looks encoded, but it is only an address.
        m = next((m for m in rx.finditer(text) if not re.search(r"[0-9a-f]{40}/", m[0])), None)
        if m:
            found[kind] = m[0]
    if len(D.HIDDEN.findall(text)) >= 3:
        found["nugget_hidden"] = "".join(D.HIDDEN.findall(text))
    if "nugget_command" not in found:
        for m in FENCE.finditer(text):
            if (hit := ACTIVE.search(m[2])) and len(m[2].strip()) >= 40:
                line = next((x for x in m[2].splitlines() if ACTIVE.search(x)), hit[0])
                found["nugget_code"] = line.strip()
                break
    return [(k, found[k]) for k in ORDER if k in found]


def fingerprint(kind, text):
    return sha256(f"{kind}|{re.sub(r'\\s+', ' ', text).strip()}".encode())[:16]


def find(run_dir, state):
    """Every nugget in the captured files that the journal refers to, from bytes that still match their hash."""
    files, seen = {}, {}
    for oid, o in sorted(state["observations"].items()):
        m = re.search(r"#sha256=([0-9a-f]{64})", o["locator"])
        if m:
            files.setdefault((m[1], o["record"]), (oid, o))
    for (digest, record), (oid, o) in sorted(files.items(), key=lambda x: (x[0][1], x[1][0])):
        blob = Path(run_dir) / "captures" / f"{digest}.bin"
        if not blob.is_file() or sha256(data := blob.read_bytes()) != digest:
            continue
        source = state["sources"][o["source_id"]]
        for kind, text in scan(_strings(source["origin"], record, data)):
            row = seen.setdefault((kind, fingerprint(kind, text)), {"kind": kind, "print": fingerprint(kind, text), "text": text, "record": record,
                                                                    "basis": [], "publishers": [], "records": []})
            for key, value in (("basis", oid), ("publishers", source["publisher"]), ("records", record)):
                if value not in row[key]:
                    row[key].append(value)
    return sorted(seen.values(), key=lambda r: (ORDER.index(r["kind"]), r["print"]))[:MAX_NUGGETS]


def phrase(text):
    """A distinctive piece for an exact search: the longest part without quotes or operators."""
    parts = re.split(r"[\"'\\<>|`\n]+", text)
    best = max((re.sub(r"\s+", " ", p).strip() for p in parts), key=len, default="")[:90]
    return best if len(best) >= 16 else None


def collect(p):
    """Are we the only ones? One exact search in public GitHub issues for a few nuggets. Never for a key or personal text."""
    checked = 0
    for row in find(p.dir, p.ledger.read()["state"]):
        words = None if row["kind"] in PRIVATE | {"nugget_hidden"} else phrase(row["text"])
        if words is None or checked == MAX_CHECKS or not p.can_act(searches=True):
            continue
        checked += 1
        cap = p.fetcher.get("api.github.com", "/search/issues", [("q", f'"{words}"'), ("per_page", 1)])
        try:
            total = cap.json()["total_count"] if cap.status == "observed" else None
        except (ValueError, KeyError, TypeError):
            total = None
        source = p.source("https://api.github.com/search/issues", "GitHub issue search", "github-search")
        if type(total) is int:
            # The outcome and the capture it came from go into the journal together; the report reads them back from there.
            p.finish(p.reserve(source, f"Attention check {row['print']}: {total} public GitHub issues, capture {cap.sha256}"), "no_result", [])


REPORT = ("kind", "what", "record", "publisher", "url", "sha256", "quote", "question", "others", "why", "harmless")


def report(run_dir, state):
    """The section "Golden nuggets" of a result, for every kind of run."""
    return [{**{k: row[k] for k in REPORT}, "next": row["expected"]} for row in questions(run_dir, state)]


def _others(run_dir, state, row):
    """What is known about attention from others, from the journal and the captured search answer."""
    for a in state["attempts"].values():
        m = CHECK.match(str(a["query"]))
        if m and m[1] == row["print"]:
            try:
                data = (Path(run_dir) / "captures" / f"{m[3]}.bin").read_bytes()
                if sha256(data) == m[3] and json.loads(data)["total_count"] == int(m[2]):
                    return int(m[2])
            except (OSError, ValueError, KeyError, TypeError):
                return None
    return None


def _place(state, row):
    """The address and the fingerprint of the captured file that holds the text."""
    o = state["observations"][row["basis"][0]]
    url, digest = re.match(r"(.*)#sha256=([0-9a-f]{64})", o["locator"]).groups()
    page = state["sources"][o["source_id"]]["reference"]
    return (page if re.fullmatch(r"https://github\.com/[^/]+/[^/]+/issues/\d+", page) else url), digest


def questions(run_dir, state):
    """The nuggets as questions: for the open questions of Agent Discovery and for the report section of every run."""
    out = []
    for row in find(run_dir, state):
        what, why, harmless, now = WHAT[row["kind"]]
        total = _others(run_dir, state, row)
        also = [x for x in row["records"] if x != row["record"]]
        parts = []
        if len(row["publishers"]) > 1:
            parts.append(f"The same text is at {len(row['publishers'])} sources in this run, which can be copies of each other.")
        if also:
            parts.append(f"It is also in {', '.join(also[:3])}{' and more' if len(also) > 3 else ''}.")
        if total is not None:
            parts.append("No public GitHub issue with the same words was found. That does not prove that nobody noticed." if total == 0 else
                         f"{total} public GitHub {'issue holds' if total == 1 else 'issues hold'} the same words, so others have at least seen it.")
        elif row["kind"] in PRIVATE:
            parts.append("Not searched, because searching would spread it further.")
        else:
            parts.append("Not checked outside this run.")
        where = f"{row['publishers'][0]}, {row['record']}"
        # A key is reported as it stands. Of a chat or invisible characters the place is reported; a line says nothing by itself.
        shown = "" if row["kind"] in {"nugget_personal", "nugget_hidden"} else f": “{quote(row['text'])}”"
        url, digest = _place(state, row)
        out.append({"what": what, "publisher": row["publishers"][0], "url": url, "sha256": digest,
                    "quote": quote(row["text"], 300) if shown else None, "others": " ".join(parts), "why": why, "harmless": harmless,
                    "kind": row["kind"], "print": row["print"], "record": row["record"], "basis": row["basis"],
                    "question": f"Are we the only ones who noticed {what} in {where}{shown}?",
                    "rationale": f"Others: {' '.join(parts)} Why it matters: {why} Harmless if: {harmless}.", "expected": now})
    return out
