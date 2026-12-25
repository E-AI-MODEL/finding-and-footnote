"""Who says it, and what it would let an attacker do: two things that a reader needs before a name or a number means anything.

The first comes from the CVE Program's own list of publishers, the second from the CVSS vector in the record. Both are read by fixed rules."""
from __future__ import annotations

import re

from .publishers import LIST

KINDS = (("C", "a security response team"), ("V", "a maker of products"), ("O", "an open source project"), ("B", "a platform where others report vulnerabilities"), ("R", "a security research group"), ("H", "an online service"))
# The one publisher that readers meet most and that the list describes only by its role.
NOTES = {"mitre": "MITRE is a US not-for-profit organisation that runs the administration of the CVE Program. It registers, on request, what no other publisher covers."}


def _plain(name):
    return re.sub(r"[^a-z0-9]", "", re.sub(r"\b(?:inc|incorporated|llc|ltd|corp|corporation|company|foundation|software|systems|project|gmbh|the)\b\.?", "", str(name).lower()))


def own_product(short, vendors):
    """Does the publisher write about something it makes itself? None when the record names no maker."""
    names = {_plain(v) for v in vendors} - {"", "na", "unknown"}
    if not names:
        return None
    row = LIST.get(short)
    ours = {_plain(short.removesuffix("_M"))} | ({_plain(row[0])} if row else set())
    return bool({n for n in names for o in ours if o and (n == o or (len(o) > 3 and (n.startswith(o) or o.startswith(n) and len(n) > 3)))})


def about(short, name, vendors):
    """One or two sentences about the publisher of a record."""
    own = own_product(short, vendors)
    row = LIST.get(short)
    if short in NOTES:
        first = NOTES[short]
    elif row:
        # Of its own product only "the maker" matters. About somebody else's, the kind that reports about others says most.
        shown = [] if own else [text for k, text in KINDS if k in row[2] and k in "CBR"][:2] or [text for k, text in KINDS if k in row[2]][:1]
        full = row[0].rstrip(".")
        place = f", {row[1]}" if row[1] and row[1] not in {"n/a", "N/A"} else ""
        first = f"{full}{place}" + (f": {' and '.join(shown)}." if shown else ".")
    else:
        first = f"{name} is not on the CVE Program's list of publishers under that name."
    maker = next((v for v in vendors if _plain(v) not in {"", "na", "unknown"}), None)
    if own:
        return f"{first} It makes the product itself."
    return first + (f" It is not the maker: that is {maker}." if maker and own is False else "")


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
