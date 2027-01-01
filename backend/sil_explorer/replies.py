"""Whether a reply has the form that its source publishes.

A login page, a broken file or another document can arrive with HTTP 200. Read as an empty list it would say that a
source knows nothing, while nothing was read at all. Such a reply is a failed request, like a source that is down.
Only the outer form is checked here: what stands inside it stays the work of each reader.
"""
from __future__ import annotations

import json
import re

from . import use_ngbse

use_ngbse()
from ngbse.public_transport import ApiReply  # noqa: E402

UNREADABLE = "unreadable_reply"
# (host, path, the key that holds the content, its type). Without a key the document itself has that type.
FORMS = tuple((host, re.compile(path), key, kind) for host, path, key, kind in (
    ("services.nvd.nist.gov", r"/rest/json/cves/2\.0", "vulnerabilities", list),
    ("services.nvd.nist.gov", r"/rest/json/cvehistory/2\.0", "cveChanges", list),
    ("cveawg.mitre.org", r"/api/cve/CVE-[\d-]+", "cveMetadata", dict),
    ("api.osv.dev", r"/v1/vulns/[^/]+", "id", str),
    ("api.first.org", r"/data/v1/epss", "data", list),
    ("www.cisa.gov", r".*/known_exploited_vulnerabilities\.json", "vulnerabilities", list),
    ("raw.githubusercontent.com", r"/cisagov/kev-data/.*\.json", "vulnerabilities", list),
    ("raw.githubusercontent.com", r"/CVEProject/cvelistV5/.*/CVE-[\d-]+\.json", "cveMetadata", dict),
    ("raw.githubusercontent.com", r"/github/advisory-database/.*\.json", "id", str),
    ("raw.githubusercontent.com", r"/canonical/ubuntu-security-notices/.*\.json", "id", str),
    ("api.github.com", r"/search/[a-z]+", "items", list),
    ("api.github.com", r"/advisories", None, list),
    ("api.github.com", r"/advisories/GHSA-[^/]+", "ghsa_id", str),
    ("api.github.com", r"/repos/[^/]+/[^/]+/(?:commits|pulls|issues)", None, list),
    ("euvdservices.enisa.europa.eu", r"/api/search", "items", list),
    ("api.msrc.microsoft.com", r"/sug/v2\.0/en-US/vulnerability/CVE-[\d-]+", "cveNumber", str),
    ("access.redhat.com", r"/hydra/.*\.json", "name", str),
    ("ubuntu.com", r"/security/cves/.*\.json", "id", str),
    ("ftp.suse.com", r".*\.json", "document", dict),
    ("vulnerability.circl.lu", r"/api/(?:kev|sighting)/", "data", list),
))
METASPLOIT_LIST = ("raw.githubusercontent.com", "/rapid7/metasploit-framework/master/db/modules_metadata_base.json")
EXPLOIT_LIST = ("gitlab.com", "/exploit-database/exploitdb/-/raw/main/files_exploits.csv")


def readable(host, path, body):
    """False only when the source is known and its reply has another form."""
    if (host, path) == EXPLOIT_LIST:
        return body.removeprefix(b"\xef\xbb\xbf").startswith(b"id,")
    if (host, path) == METASPLOIT_LIST:             # 16 MB at most, and read in full by its own reader
        return body.lstrip()[:1] == b"{" and b'"references"' in body
    form = next(((key, kind) for known, rx, key, kind in FORMS if known == host and rx.fullmatch(path)), None)
    if form is None:
        return True
    key, kind = form
    try:
        doc = json.loads(body)
    except ValueError:
        return False
    if key is not None:
        doc = doc.get(key) if isinstance(doc, dict) else None
    return isinstance(doc, kind)


def checked(transport):
    """The same transport, in which a reply that cannot be what was asked for counts as an error."""
    def call(method, host, path, **kw):
        reply = transport(method, host, path, **kw)
        if reply.status != "observed" or readable(host, path, reply.body or b""):
            return reply
        return ApiReply("error", headers=reply.headers, http_status=reply.http_status, detail=UNREADABLE)
    return call
