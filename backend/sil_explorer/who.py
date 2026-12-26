"""Who says it, and what it would let an attacker do: two things that a reader needs before a name or a number means anything.

The first comes from the CVE Program's own list of publishers, with kind and size from `organisations.py`. The second comes from the CVSS
vector in the record. Both are read by fixed rules."""
from __future__ import annotations

import re

from .organisations import ALSO, FACTS
from .publishers import LIST

KINDS = (("C", "a security response team"), ("V", "a maker of products"), ("O", "an open source project"), ("B", "a platform where others report vulnerabilities"), ("R", "a security research group"), ("H", "an online service"))
# The one publisher that readers meet most and that the list describes only by its role.
NOTES = {"mitre": "It runs the administration of the CVE Program, and registers on request what no other publisher covers."}
# What the official name itself says. A name without such a word gets no kind.
FORMS = ((re.compile(r"\b(?:Foundation|Association|e\.V)\b"), "a foundation or association"), (re.compile(r"\bUniversity\b"), "a university"),
         (re.compile(r"\b(?:National Cyber\w*|Security Agency|Agency of|EU Agency|Ministry|Directorate|Computer Emergency Response Team of the Republic|Indian Computer Emergency)\b"), "a public body"),
         (re.compile(r"\b(?:Inc|Incorporat(?:ed|ion)|LLC|Ltd|LTD|Limited|GmbH|Corp|Corporation|Co|S\.p\.A|S\.?A\.?S?|SASU|B\.?V|N\.V|AG|AB|Oy|Pty|S\.?r\.?l|SRL|S\.?L|SLU|SE|PLC|PBC|K\.K|LLP|Company|ApS|A/S|AS|a\.s|s\.? ?r\.? ?o|Kft|KG|Sp\. z o\.o)(?=[\s,.)]|$)"), "a commercial company"))


_ANY_CASE = {k.lower(): k for k in LIST}


def _row(short):
    """The entry in the list. The list and the records do not always agree on capitals."""
    return LIST.get(short) or LIST.get(_ANY_CASE.get(str(short).lower(), ""))


def _plain(name):
    return re.sub(r"[^a-z0-9]", "", re.sub(r"\b(?:inc|incorporated|llc|ltd|corp|corporation|company|foundation|software|systems|project|gmbh|the)\b\.?", "", str(name).lower()))


def own_product(short, vendors):
    """Does the publisher write about something it makes itself? None when the record names no maker."""
    names = {_plain(v) for v in vendors} - {"", "na", "unknown"}
    if not names:
        return None
    row = _row(short)
    ours = {_plain(short.removesuffix("_M"))} | ({_plain(row[0])} if row else set())
    # Two names of one organisation: Chrome writes about Google Chrome.
    if {ALSO[o] for o in ours if o in ALSO} & {ALSO.get(n, n) for n in names}:
        return True
    return bool({n for n in names for o in ours if o and (n == o or (len(o) > 3 and (n.startswith(o) or o.startswith(n) and len(n) > 3)))})


def facts(*names):
    """(kind, size, source) of the first of these names that the hand-kept list holds."""
    for n in names:
        if (k := ALSO.get(_plain(n), _plain(n))) in FACTS:
            return FACTS[k]
    return None


def _is(found, name, kinds=""):
    """"a commercial company, owned by Microsoft, with about 3,000 employees (2026, an estimate)", or what the name and the list say."""
    if found:
        return found[0] + (f", with {found[1]}" if found[1] else "")
    if "O" in kinds:
        return "a maker of software, partly or wholly open source" if "V" in kinds else "an open source project"
    return next((kind for form, kind in FORMS if form.search(name)), "")


def _maker(vendors):
    return next((v for v in vendors if _plain(v) not in {"", "na", "unknown"}), None)


def about(short, name, vendors):
    """Two or three sentences about the publisher of a record: what kind of organisation, how large, and whether it made the product."""
    own, row, maker = own_product(short, vendors), _row(short), _maker(vendors)
    if row:
        place = f", {row[1]}" if row[1] and row[1] not in {"n/a", "N/A"} else ""
        kind = _is(facts(short, row[0]), row[0], row[2])
        first = f"{row[0].rstrip('.')}{place}{f': {kind}' if kind else ''}."
        # Of its own product only "the maker" matters. About somebody else's, the kind that reports about others says most.
        roles = [text for k, text in KINDS if k in row[2] and k in "CBR"][:2] or [text for k, text in KINDS if k in row[2] and "O" not in row[2]][:1]
        if short in NOTES:
            first += " " + NOTES[short]
        elif not own and roles:
            first += f" It is {' and '.join(roles)}."
    else:
        first = f"{name} is not on the CVE Program's list of publishers under that name."
    if own:
        return f"{first} It makes the product itself."
    made = facts(maker) if maker else None
    return first + (f" It is not the maker: that is {maker}{f', {_is(made, maker)}' if made else ''}." if maker and own is False else "")


def sources(short, vendors):
    """[(publisher, address)] of the kinds and sizes in `about`."""
    row, maker = _row(short), _maker(vendors)
    found = [facts(short, row[0]) if row else None, facts(maker) if maker and own_product(short, vendors) is False else None]
    return list(dict.fromkeys(f[2] for f in found if f))


def effect(vector):
    """What the vector says in plain words: from where, with which access, and what an attacker can then do. "" when it cannot be read."""
    v = dict(p.split(":", 1) for p in str(vector).split("/")[1:] if ":" in p)
    where = {"N": "over the network", "A": "from the same local network", "L": "with access to the device", "P": "with the device in hand"}.get(v.get("AV"))
    account = {"N": "without an account", "L": "with an ordinary account", "H": "with an administrator account"}.get(v.get("PR"))
    if not where or not account:
        return ""
    can = [text for key, old, text in (("VC", "C", "read data that is not theirs"), ("VI", "I", "change data"), ("VA", "A", "make it stop working")) if (v.get(key) or v.get(old)) == "H"]
    then = f" and can then {', '.join(can[:-1]) + ' and ' + can[-1] if can[1:] else can[0]}" if can else ", with a limited effect"
    user = " after somebody clicks or opens something" if v.get("UI") in {"R", "P", "A"} else ""
    return f"An attacker comes in {where} {account}{user}{then}."
