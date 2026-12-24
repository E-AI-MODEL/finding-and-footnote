"""Checks the statement that a new advisory reference stood in the CVE record first. A possible origin, never a proven transfer."""
from __future__ import annotations

import json
import re

from . import use_ngbse
from .conclude import clean
from .public import expand

use_ngbse()
import sil_freshness as F  # noqa: E402
import sil_sources as S  # noqa: E402


def schema(text, arr):
    return {"record": text(40), "added": arr(text(600), 20), "containers": arr(text(80), 8), "previous_version_at": text(40), "version_at": text(40), "url": text(600),
            "captures": arr(text(64), 2)}


def problem(v, c, evidence):
    """Read both versions of the CVE record again: did it gain these references, and before the advisory did?"""
    o = c["origin"]
    try:
        if c["kind"] != "revision" or c["field"] != "references" or c["panels"][0]["channel"] != "advisory-db-git" or not o["added"]:
            return "an origin belongs to new references of an advisory"
        if not v.names_cve(c["record"], o["record"]):
            return "the advisory does not name this CVE"
        versions, commits = [], []
        for digest, at in zip(o["captures"], (o["previous_version_at"], o["version_at"]), strict=True):
            seen = [x for x in v.observations.values() if x["record"] == o["record"] and x["version_at"] == at and f"#sha256={digest}" in x["locator"]
                    and "/CVEProject/cvelistV5/" in x["locator"].split("#")[0]]
            if not seen or not v.capture_ok(digest):
                return "a version of the CVE record is not in the journal"
            doc = json.loads((v.captures / f"{digest}.bin").read_bytes())
            if doc["cveMetadata"]["cveId"] != o["record"]:
                return "the captured file is another record"
            versions.append(S.cve5_references(doc))
            commits.append(re.search(r";commit=([0-9a-f]{40})", seen[0]["locator"]))
        gained = {clean(u, 600): names for u, names in versions[1].items() if u not in versions[0]}
        if not set(o["added"]) <= set(gained) or sorted({clean(n, 80) for u in o["added"] for n in gained[u]})[:8] != o["containers"]:
            return "the CVE record did not gain these references"
        before, after = (set(json.loads(expand(evidence[p["evidence_ref"]]["recorded_value"], evidence[p["evidence_ref"]]["sha256"], p["channel"], p["record"], "references", v.captures)))
                         if p["evidence_ref"] else set() for p in c["panels"])
        if not all(any(r == u or r.endswith(" " + u) for r in after - before) for u in o["added"]):
            return "the advisory did not gain these references"
        if not F.parse(c["panels"][0]["effective_at"]) < F.parse(o["version_at"]) <= F.parse(c["panels"][1]["effective_at"]):
            return "the CVE record did not change between the two versions of the advisory"
        if not commits[1] or o["url"] != f"https://github.com/CVEProject/cvelistV5/commit/{commits[1][1]}":
            return "the address does not fit the recorded commit"
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return "the origin could not be read again"
    return None
