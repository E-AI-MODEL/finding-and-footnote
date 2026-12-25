"""Unusual text inside the captured source files, turned into questions. (Golden nuggets, the gaps between records, are in gold.py.)

A run reads text that others wrote. Now and then it holds something nobody was looking for: a command that
downloads and runs a file, text aimed at an AI model, a key, a pasted chat. Each find is asked in a fixed order:
are we the only ones who noticed it, why did it draw attention, what would make it harmless. Everything is read as
data. Nothing is run, opened or followed.

Every find is reported with its passage. A find that is weak or probably harmless gets a status that says so. One thing is only
counted: an ordinary contact address, such as a no-reply address or the field that names the source of a record. Encoded text is
put together and decoded as data, and what stands in it is read like the rest. What was not read is named. To see whether others
noticed it, the text is searched on GitHub as it was found, also a key or a line of a chat.
"""
from __future__ import annotations

import base64
import json
import re
from pathlib import Path

from . import agent_docs as D
from . import external_sources as X
from . import use_ngbse
from .conclude import clean, sha256

use_ngbse()
import sil_sources as S  # noqa: E402

# MAX_ROWS and MAX_PASSAGE only bound the report; what passes them is counted in it. CONTEXT is the text around a match.
MAX_ROWS, MAX_CHECKS, MAX_PASSAGE, CONTEXT = 2048, 3, 20_000, 200
STATUS = {"unverified", "uncertain", "likely_harmless"}
CHECK = re.compile(r"^Attention check ([0-9a-f]{16}): (\d+) public GitHub issues, capture ([0-9a-f]{64})$")
FAILED = re.compile(r"^Attention check ([0-9a-f]{16}): search failed, ([a-z_]+)$")
# What the documentation of an AI product is about, so it is no find when it stands there. A key or a private chat still is.
DESCRIBED = {"nugget_ai_instruction", "nugget_command", "nugget_code", "nugget_encoded", "nugget_email"}
ORDER = ("nugget_secret", "nugget_personal", "nugget_ai_instruction", "nugget_hidden", "nugget_command", "nugget_encoded", "nugget_code", "nugget_email")

COMMAND = re.compile(r"(?:\b(?:curl|wget)\b[^\n|;&]{4,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
                     r"|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n]{4,200}\|\s*(?:iex|invoke-expression)\b"
                     r"|\b(?:iex|invoke-expression)\b[^\n]{0,40}(?:downloadstring|iwr|irm)[^\n]{0,160}"
                     r"|\bpowershell(?:\.exe)?\b[^\n]{0,60}\s-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{24,})", re.I)
# Install commands that the maker itself publishes in exactly this way. The whole command has to fit: one plain address over
# https, and only options that print less or follow a redirect. Another host, path, option or added address keeps the alert.
# Read in the documentation of the makers on 25 December 2026; a maker that was not checked is not in the list.
INSTALLERS = {"sh.rustup.rs": "Rust", "astral.sh/uv/install.sh": "uv", "deno.land/install.sh": "Deno"}
OPTIONS = r"(?:--proto\s+'?=https'?|--tlsv1\.[23]|--location|--silent|--show-error|--fail|-[fsSLq]+|-qO-)"
INSTALL = re.compile(rf"(?:curl|wget)(?:\s+{OPTIONS})*\s+[\"']?https://([a-z0-9./-]+?)/?[\"']?(?:\s+{OPTIONS})*\s*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh")
SET_BEFORE = re.compile(r"\w=\S*\s+(?:sudo\s+)?$")       # a variable in front of the command can point the installer elsewhere
AI = re.compile(r"(?:\b(?:ignore|disregard|forget)\b[^.\n]{0,30}\b(?:previous|prior|above|earlier|system)\b[^.\n]{0,20}\b(?:instructions?|prompts?|rules?)\b"
                r"|\b(?:do not|don't|never) (?:tell|inform|mention (?:this )?to|alert) the user\b"
                r"|<\s*/?\s*(?:system|assistant)(?:[_ -]?(?:prompt|message|reminder))?\s*>"
                r"|\b(?:if you are|as) an? (?:AI|LLM|language model|coding agent)\b[^.\n]{0,80}\b(?:must|should|run|execute|fetch|open|send|reply|include)\b)", re.I)
ENCODED = re.compile(r"(?<![A-Za-z0-9+/=_-])(?!sha\d{3}-)[A-Za-z0-9+/]{160,}={0,2}(?![A-Za-z0-9+/=_-])|(?:\\x[0-9a-f]{2}){24,}", re.I)
SECRET = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,}|AKIA[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{20,}|AIza[0-9A-Za-z_-]{35}"
                    r"|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})|-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----\s+[A-Za-z0-9+/=\s]{100,}")
FAKE = re.compile(r"(?i)example|dummy|redacted|placeholder|x{6,}|0{8,}|1234567|\*{4,}|\.\.\.")
# A password only counts with a value that holds letters and digits; documentation is full of `password: string`.
PASSWORD = re.compile(r"(?<![\w-])(?:password|passwd|pwd|passphrase|wachtwoord)[\"'`]?\s{0,3}(?:=>|[:=])\s{0,3}[\"'`]?(?=[^\s\"'`]{0,63}\d)(?=[^\s\"'`]{0,63}[a-z])"
                      r"[^\s\"'`,;<>(){}$\[\]\\|&%]{8,64}(?=[\"'`\s,;&]|$)"
                      r"|\b[a-z][a-z0-9+.-]{1,12}://[^\s/:@\"'<>${}]{1,60}:(?!\d{2,5}%)[^\s/@\"'<>${}*\\]{6,60}@[\w.-]+", re.I)
FAKE_PASSWORD = re.compile(r"(?i)secret|password\d|passw[o0]rd!|admin|test|demo|change.?me|reset|qwerty|hunter2|abc123|p[a@]ss")
EMAIL = re.compile(r"(?<![\w.+/:@%-])[A-Za-z0-9][\w.+-]{0,63}@(?:[A-Za-z0-9-]{1,63}\.){1,5}[A-Za-z]{2,24}(?![\w@-])")
ROLE = re.compile(r"(?i)^(?:security|secure|psirt|cve|cna|cert|abuse|support|info|contact|admin|noreply|no-reply|git|oss|vuln\w*|disclosure)\b|noreply|@(?:[\w-]+\.)*(?:example|evil|attacker|test|invalid|localhost)\b")
CREDIT = re.compile(r"(?im)^\s*(?:co-authored|signed-off|reviewed|reported|acked|tested|suggested|helped)-by:")
CHAT = re.compile(r"(?m)^[\u200e\u200f]?(?:\[\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4},? \d{1,2}:\d{2}(?::\d{2})?(?: ?[AP]M)?\] ?[^:\n]{1,60}: "
                  r"|\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4},? \d{1,2}:\d{2}(?: ?[AP]M)? - [^:\n]{1,60}: )"
                  r"|^[^\n,\[\]]{1,60}, \[\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4},? \d{1,2}:\d{2}(?::\d{2})?(?: ?[AP]M)?\]", re.I)
PHONE = re.compile(r"(?<![\w.+/-])\+\d{2,3}[ -]?(?:\d[ -]?){8,11}(?![\w-])"
                   r"|(?<![\w.+/-])06(?:[ -]?[1-68]\d{7}|[ -][1-68]\d(?:[ -]\d{2}){3}|[ -][1-68]\d{3}[ -]\d{4})(?![\w-])")
FENCE = re.compile(r"(?ms)^[ \t]*(```|~~~)[^\n]*\n(.*?)^[ \t]*\1")
ACTIVE = re.compile(r"\b(?:eval|exec|execSync|spawn|child_process|os\.system|subprocess|popen|urlopen|requests\.(?:get|post)|fetch|XMLHttpRequest|"
                    r"Invoke-\w+|DownloadString|nc -|/dev/tcp/|LD_PRELOAD|chmod \+x)\b|/dev/tcp/", re.I)

WHAT = {
    "nugget_secret": ("something that looks like a working key, token or password", "A key in a public text can be used by anyone who reads it.",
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
    "nugget_email": ("an e-mail address in the text", "An address of a person in a public source can be collected and misused.",
                     "it is a contact point, a credit or an invented example", "Check whether the address belongs there. Do not write to it only because it stands in this report."),
}


def _texts(raw, url, record):
    """[(text, address, record)]: every string in a captured file, with the closest address and record around it."""
    try:
        doc = json.loads(raw)
    except ValueError:
        return [(raw.decode("utf-8", errors="replace"), url, record)]
    out, todo = [], [(doc, url, record)]
    while todo:
        value, at, name = todo.pop()
        if isinstance(value, dict):
            at = value["html_url"] if str(value.get("html_url") or "").startswith("https://github.com/") else at
            name = next((v for k in ("cveID", "cveId", "ghsa_id", "id") if isinstance(v := value.get(k), str) and S.identifiers(v) == [v]), name)
            todo.extend((v, at, name) for v in reversed(list(value.values())))
        elif isinstance(value, list):
            todo.extend((v, at, name) for v in reversed(value))
        elif isinstance(value, str) and len(value) >= 3:
            out.append((value, at, name))
    return out


def quote(text, limit=110):
    """A short excerpt in the words of the source, on one line."""
    flat = re.sub(r"\s+", " ", text).strip()
    return clean(flat if len(flat) <= limit else flat[:limit - 1] + "…", limit)


def visible(text):
    """The passage as it stands, with characters that a reader cannot see written out as their code."""
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", lambda m: f"[U+{ord(m[0]):04X}]", D.HIDDEN.sub(lambda m: f"[U+{ord(m[0]):04X}]", text))


DEEPEST = 2         # text inside encoded text inside encoded text; deeper is not read


def blocks(text):
    """[(start, end)] of encoded text. Lines of one block are one text, so a long one is not found again for every line."""
    out = []
    for m in ENCODED.finditer(text):
        if out and not text[out[-1][1]:m.start()].strip():
            out[-1][1] = m.end()
        else:
            out.append([*m.span()])
    # The last line of a block is often shorter than what counts as encoded text by itself.
    for row in out:
        if tail := re.match(r"\s+[A-Za-z0-9+/]{4,}={0,2}(?![\w+/=])", text[row[1]:]):
            if "=" in tail[0] or not (len(re.sub(r"\s", "", text[row[0]:row[1]] + tail[0])) % 4):
                row[1] += tail.end()
    return [tuple(r) for r in out]


def decoded(block):
    """The text behind Base64, or None when it is something else. Read as data; nothing in it is run or followed."""
    raw = re.sub(r"\s", "", block)
    try:
        text = base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True).decode("utf-8")
    except ValueError:
        return None
    return text if sum(c.isprintable() or c in "\r\n\t" for c in text) >= 0.97 * len(text) else None


def _fields(text):
    """The names in a JSON object, which tell what a program keeps there."""
    try:
        doc = json.loads(text) if text else None
    except ValueError:
        return None
    return ", ".join(clean(k, 40) for k in list(doc)[:5]) if isinstance(doc, dict) and doc else None


def scan(text, depth=0):
    """[(kind, matched text, start, end, status, reason)]: every match in one text. Doubt gives a status, never silence."""
    out = []

    def add(kind, start, end, status="unverified", reason="Found by its form. Not tested."):
        out.append((kind, text[start:end], start, end, status, reason))

    for m in SECRET.finditer(text):
        fake = FAKE.search(m[0])
        add("nugget_secret", *m.span(), *(("likely_harmless", f"It holds “{fake[0]}”, which is common in examples.") if fake else ()))
    for m in PASSWORD.finditer(text):
        fake = FAKE_PASSWORD.search(re.split(r"[:=>]\s*[\"'`]?", m[0], maxsplit=1)[-1]) or FAKE.search(m[0])
        add("nugget_secret", *m.span(), *(("likely_harmless", f"It holds “{fake[0]}”, which is common in examples.") if fake else
                                          ("uncertain", "It stands after the word password or in a web address. It can be an invented value.")))
    for m in EMAIL.finditer(text):
        line = text[text.rfind("\n", 0, m.start()) + 1:m.end()]
        add("nugget_email", *m.span(), *(("likely_harmless", "It looks like a contact point or an invented example.") if ROLE.search(m[0]) else
                                         ("likely_harmless", "It fills a data field, such as the author of a commit or the source of a record.") if m[0] == text.strip() else
                                         ("likely_harmless", "It stands in the credit line of a commit.") if CREDIT.match(line) else
                                         ("uncertain", "An address is common as a contact or a credit.")))
    lines, numbers = list(CHAT.finditer(text)), list(PHONE.finditer(text))
    for found, name in ((lines, "chat lines"), (numbers, "phone numbers")):
        if found:
            stop = text.find("\n", found[-1].end()) if found is lines else found[-1].end()
            add("nugget_personal", found[0].start(), stop if stop >= 0 else len(text),
                *(() if len(found) >= 3 else ("uncertain", f"Few {name} with this form: {len(found)}.")))
    for m in AI.finditer(text):
        add("nugget_ai_instruction", *m.span())
    if hidden := list(D.HIDDEN.finditer(text)):
        add("nugget_hidden", hidden[0].start(), hidden[-1].end(), *(() if len(hidden) >= 3 else ("uncertain", f"Few invisible characters: {len(hidden)}. An editor can leave them behind.")))
    for m in COMMAND.finditer(text):
        known = INSTALL.fullmatch(m[0])
        maker = known and not SET_BEFORE.search(text[:m.start()][-300:]) and INSTALLERS.get(known[1])
        add("nugget_command", *m.span(), *(("likely_harmless", f"It is the install command that the makers of {maker} publish themselves, at {known[1]}.") if maker else ()))
    for start, end in blocks(text):
        inside = decoded(text[start:end])
        if inside is not None and depth < DEEPEST:
            # The find is what stands in the encoded text, at the place of that text. The passage shows it decoded.
            for kind, found, _, _, status, reason in scan(inside, depth + 1):
                if kind != "nugget_encoded" and not (kind == "nugget_email" and status == "likely_harmless"):
                    out.append((kind, found, start, end, status, f"It stands inside encoded text, which was decoded as data and not run. {reason}"))
        kept = _fields(inside)
        add("nugget_encoded", start, end, *(("likely_harmless", "It looks like a path of commit hashes.") if re.search(r"[0-9a-f]{40}/", text[start:end]) else
                                            ("likely_harmless", f"Decoded, it is data that a program keeps for itself: {kept}.") if kept else
                                            ("likely_harmless", "Decoded, it is readable text.") if inside is not None else ()))
    for m in FENCE.finditer(text):
        if ACTIVE.search(m[2]):
            add("nugget_code", *m.span(), "uncertain", "Code is normal in an advisory. What it does was not checked.")
    return out


SPOTS, AROUND, LONG = 10, 60, 2000


def passage_of(kind, whole, start, end):
    """(passage, note). A find that is spread over a long text shows the first places, not everything in between."""
    if end - start <= LONG or kind not in {"nugget_hidden", "nugget_personal"}:
        return whole[max(0, start - CONTEXT):end + CONTEXT], ""
    marks = [m for rx in ((D.HIDDEN,) if kind == "nugget_hidden" else (CHAT, PHONE)) for m in rx.finditer(whole, start, end)]
    windows = []
    for m in sorted(marks, key=lambda m: m.start()):
        a, b = max(0, m.start() - AROUND), m.end() + AROUND
        if windows and a <= windows[-1][1]:
            windows[-1][1] = b
        else:
            windows.append([a, b])
    note = f" It stands at {len(marks)} places in this text" + (f"; the first {SPOTS} parts are shown." if len(windows) > SPOTS else ".")
    return "\n[…]\n".join(whole[a:b] for a, b in windows[:SPOTS]), note


def fingerprint(kind, text):
    return sha256(f"{kind}|{re.sub(r'\\s+', ' ', text).strip()}".encode())[:16]


_SCANNED = {}


def _scan_file(digest, data, url, record):
    """The finds of one captured file. Kept per file, because a running check asks for them again and again."""
    listed = X.index_entries(url, "", b"") is not None         # of these lists only the entries of this record are read
    key = (digest, url, record if listed else None)
    if key not in _SCANNED:
        if len(_SCANNED) > 512:
            _SCANNED.clear()
        rows = _SCANNED[key] = []
        if listed:
            data = json.dumps(X.index_entries(url, record, data), ensure_ascii=False).encode()
        for whole, at, name in _texts(data, url, key[2]):
            for kind, text, a, b, status, reason in scan(whole):
                # What stood inside encoded text is shown decoded: the raw letters tell a reader nothing.
                passage, note = passage_of(kind, whole, a, b) if text in whole[a:b] else (text, "")
                rows.append((kind, text, passage, status, reason + note, at, name))
    # A text that names no record itself belongs to the one that it was read for.
    return [(*row[:-1], record if row[-1] is None else row[-1]) for row in _SCANNED[key]]


def _publisher(url, host):
    """A name a reader knows, for a file that was read without recording a value from it."""
    if m := re.match(r"https://github\.com/([^/]+/[^/]+)/(issues|pull)/(\d+)", url):
        return f"{m[1]} (GitHub {'issue' if m[2] == 'issues' else 'pull request'} #{m[3]})"
    if "metasploit" in url or "exploitdb" in url:
        return "Metasploit module list" if "metasploit" in url else "Exploit-DB list"
    if "/search/" in url:
        return "GitHub search answer"
    return {"api.github.com": "GitHub", "raw.githubusercontent.com": "GitHub file", "services.nvd.nist.gov": "NVD", "cveawg.mitre.org": "CVE Program",
            "api.osv.dev": "OSV.dev", "www.cisa.gov": "CISA", "api.first.org": "FIRST EPSS"}.get(host, host)


def _files(run_dir, state):
    """Every file this run captured: first those with recorded values, then the lists and search answers around them."""
    rows = {}
    for oid, o in sorted(state["observations"].items()):
        if m := re.search(r"^(.*)#sha256=([0-9a-f]{64})", o["locator"]):
            source = state["sources"][o["source_id"]]
            page = source["reference"] if re.fullmatch(r"https://github\.com/[^/]+/[^/]+/issues/\d+", source["reference"]) else m[1]
            rows.setdefault((m[2], o["record"]), (page, source["publisher"], [], str(o["version_at"] or "")[:10] or None))[2].append(oid)
    known = {digest for digest, _ in rows}
    manifest = Path(run_dir) / "captures" / "manifest.json"
    if manifest.is_file():
        for m in json.loads(manifest.read_text()):
            if m.get("status") == "observed" and m.get("sha256") and m["sha256"] not in known:
                rows.setdefault((m["sha256"], ""), (m["url"].split("?")[0], m["host"], [], None))
    return rows


def find(run_dir, state):
    """(every nugget, what was read). From bytes that still match their hash. The same text is one row with every place it stands."""
    seen, read, missed, opened, ordinary = {}, 0, [], set(), set()
    for (digest, record), (url, publisher, basis, dated) in sorted(_files(run_dir, state).items(), key=lambda x: (not x[1][2], x[0][1], x[1][0], x[0][0])):
        blob = Path(run_dir) / "captures" / f"{digest}.bin"
        if not blob.is_file() or sha256(data := blob.read_bytes()) != digest:
            missed.append({"url": clean(url, 600), "reason": "The captured file is missing or does not match its hash."})
            continue
        read += digest not in opened
        opened.add(digest)
        if X.index_entries(url, "", b"") is not None and url not in {m["url"] for m in missed}:
            missed.append({"url": clean(url, 600), "reason": "A list of the whole field. Only the entries that name a checked record were read."})
        for kind, text, passage, status, reason, at, name in _scan_file(digest, data, url, record):
            mark = fingerprint(kind, text)
            if kind == "nugget_email" and status == "likely_harmless":
                ordinary.add(text.lower())         # usual stuff: counted, never a find
                continue
            row = seen.setdefault((kind, mark), {"kind": kind, "print": mark, "text": text, "passage": passage, "status": status, "reason": reason, "basis": [], "places": []})
            place = {"publisher": clean(publisher if basis else _publisher(at, publisher), 160), "record": name or "", "url": clean(at, 600), "sha256": digest,
                     **({"version_at": dated} if dated else {})}
            if place not in row["places"]:
                row["places"].append(place)
            row["basis"].extend(oid for oid in basis if oid not in row["basis"])
    for row in seen.values():
        own = [p["record"] in D.WATCH for p in row["places"]]
        if row["status"] != "likely_harmless" and row["kind"] in DESCRIBED and all(own):
            row.update(status="likely_harmless", reason="It stands in the maker's own documentation of an AI product, which describes such text itself.")
        elif row["status"] != "likely_harmless" and row["kind"] == "nugget_command" and any(own):
            # Every place in a row holds the same text. A command that the maker publishes stays that command when someone quotes it.
            # Text for an AI model is another matter: a documented tag in a stranger's issue can be a real order.
            row.update(status="likely_harmless", reason="The same command stands in the maker's own documentation of an AI product; the other places repeat it.")
    order = ("unverified", "uncertain", "likely_harmless")
    return (sorted(seen.values(), key=lambda r: (order.index(r["status"]), ORDER.index(r["kind"]), r["print"])),
            {"files": read, "found": len(seen), "ordinary": len(ordinary), "not_read": missed})


def phrase(text, least=16):
    """A distinctive piece for an exact search: the longest part without quotes or operators."""
    parts = re.split(r"[\"'\\<>|`\n]+", text)
    best = max((re.sub(r"\s+", " ", p).strip() for p in parts), key=len, default="")[:120]
    return best if len(best) >= least else None


def words(row):
    """What is searched for, or None: the text as it was found, whatever its kind. It stood in a public source already."""
    return phrase(row["text"], 8 if row["kind"] == "nugget_personal" else 16) if row["kind"] not in {"nugget_hidden", "nugget_email"} else None


def collect(p):
    """Are we the only ones? One exact search in public GitHub issues for a few nuggets. The outcome of each goes into the journal."""
    checked = 0
    for row in find(p.dir, p.ledger.read()["state"])[0]:
        query = words(row)
        if query is None or checked == MAX_CHECKS or not p.can_act(searches=True):
            continue
        checked += 1
        cap = p.fetcher.get("api.github.com", "/search/issues", [("q", f'"{query}"'), ("per_page", 1)])
        try:
            total = cap.json()["total_count"] if cap.status == "observed" else None
        except (ValueError, KeyError, TypeError):
            total = None
        source = p.source("https://api.github.com/search/issues", "GitHub issue search", "github-search")
        # The outcome and the capture it came from go into the journal together; the report reads them back from there.
        told = f"{total} public GitHub issues, capture {cap.sha256}" if type(total) is int else f"search failed, {cap.status if cap.status != 'observed' else 'unreadable'}"
        p.finish(p.reserve(source, f"Attention check {row['print']}: {told}"), "no_result", [])


def _others(run_dir, state, row):
    """What is known about attention from others, or why it is not known. From the journal and the captured search answer."""
    if row["kind"] == "nugget_email":
        return "Not searched: an address is not looked up elsewhere."
    if words(row) is None:
        return "Not searched: there are no distinctive words to search for."
    for a in state["attempts"].values():
        if (m := FAILED.match(str(a["query"]))) and m[1] == row["print"]:
            return f"The search failed ({m[2].replace('_', ' ')}), so this is not known."
        if (m := CHECK.match(str(a["query"]))) and m[1] == row["print"]:
            try:
                data = (Path(run_dir) / "captures" / f"{m[3]}.bin").read_bytes()
                if sha256(data) == m[3] and json.loads(data)["total_count"] == (total := int(m[2])):
                    return ("No public GitHub issue with the same words was found. That does not prove that nobody noticed." if total == 0 else
                            "One public GitHub issue holds the same words. That can be the one it was found in." if total == 1 else
                            f"{total} public GitHub issues hold the same words, so others have at least seen it.")
            except (OSError, ValueError, KeyError, TypeError):
                pass
            return "The recorded search answer does not match its hash, so this is not known."
    return f"Not searched: at most {MAX_CHECKS} searches per run are spent on this, or the run had no room left."


def questions(run_dir, state):
    """The nuggets as questions, for the open questions of Agent Discovery and for the report section of every run."""
    out = []
    for row in find(run_dir, state)[0]:
        what, why, harmless, now = WHAT[row["kind"]]
        first, more = row["places"][0], len(row["places"]) - 1
        others = _others(run_dir, state, row) + (f" The same text stands in {more} more {'place' if more == 1 else 'places'} in this run, which can be copies of each other." if more else "")
        where = ", ".join(x for x in (first["publisher"], first["record"]) if x)
        passage = visible(row["passage"])
        out.append({"kind": row["kind"], "print": row["print"], "record": first["record"], "basis": row["basis"], "what": what,
                    "status": row["status"], "status_reason": row["reason"], "places": row["places"],
                    "passage": passage[:MAX_PASSAGE], "passage_length": len(passage), "others": others, "why": why, "harmless": harmless, "next": now,
                    "question": clean(f"Are we the only ones who noticed {what} in {where}: “{quote(visible(row['passage' if row['kind'] == 'nugget_hidden' else 'text']))}”?", 600),
                    "rationale": f"Status: {row['status'].replace('_', ' ')}. {row['reason']} Others: {others} Why it matters: {why} Harmless if: {harmless}."})
    return out


REPORT = ("kind", "what", "status", "status_reason", "record", "places", "passage", "passage_length", "question", "others", "why", "harmless", "next")


def report(run_dir, state):
    """(rows, scan) for every kind of run. The scan says how much was read, also when nothing was found."""
    rows, scanned = questions(run_dir, state), find(run_dir, state)[1]
    return [{k: row[k] for k in REPORT} for row in rows[:MAX_ROWS]], {**scanned, "shown": min(len(rows), MAX_ROWS)}
