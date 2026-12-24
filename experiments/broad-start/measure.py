"""Read-only measurement, see README.md. Prints one JSON document. A step that fails is reported, never filled in."""
import gzip, json, os, sys, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from sil_explorer import use_ngbse
use_ngbse()
import sil_sources as S  # noqa: E402
from sil_explorer import silence  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0?"
DELTA = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/delta.json"
out = {"reference": NOW.isoformat(), "reads": [], "kinds": {}, "failed": []}


def get(url, name=None, token=False):
    head = {"User-Agent": "SIL-Explorer/1 (public research, read-only)", "Accept": "application/json"}
    if token and os.environ.get("GITHUB_TOKEN"):
        head["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    t = time.monotonic()
    with urllib.request.urlopen(urllib.request.Request(url, headers=head), timeout=120) as r:
        raw = r.read()
    if name:
        out["reads"].append({"read": name, "seconds": round(time.monotonic() - t, 2), "bytes": len(raw), "gzip": len(gzip.compress(raw, 6))})
    return json.loads(raw)


def step(name, fn):
    try:
        return fn()
    except Exception as e:  # noqa: BLE001
        out["failed"].append({"step": name, "why": f"{type(e).__name__}: {str(e)[:200]}"})
        return None


def nvd(query, name):
    rows, start = [], 0
    while True:
        doc = get(f"{NVD}{query}&resultsPerPage=2000&startIndex={start}", f"{name} {start}")
        rows += [v["cve"] for v in doc["vulnerabilities"]]
        start += 2000
        if start >= doc["totalResults"]:
            return rows
        time.sleep(6.5)


def squash(v):
    return " ".join(str(v or "").split())


def record(cve):
    _, year, number = cve.split("-")
    try:
        return cve, get(f"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{number[:-3]}xxx/{cve}.json")
    except Exception as e:  # noqa: BLE001
        return cve, type(e).__name__


def left_out(rows, name):
    """The rule of silence.py on every record that NVD has a product list for."""
    listed = {r["id"]: r for r in rows if S.nvd_fields(r)["cpe_ranges"]}
    t = time.monotonic()
    with ThreadPoolExecutor(24) as pool:
        docs = dict(pool.map(record, listed))
    seconds, hits, unread = round(time.monotonic() - t, 1), [], 0
    for cve, doc in docs.items():
        if isinstance(doc, str):
            unread += 1
            continue
        cna = (doc.get("containers") or {}).get("cna") or {}
        text = " ".join(str(d.get("value") or "") for d in cna.get("descriptions") or [] if str(d.get("lang", "")).lower().startswith("en"))
        names = silence._affected_names(json.dumps(S.cve_record_fields(doc)["cna_affected"])) if hasattr(S, "cve_record_fields") else [
            n for a in cna.get("affected") or [] for n in (a.get("product"), a.get("packageName")) if n and silence.key(n) not in {"na", "unknown", "unspecified"}]
        gone = silence.missing(names, silence._vulnerable(json.dumps(S.nvd_fields(listed[cve])["cpe_ranges"])), text)
        if gone:
            hits.append({"cve": cve, "missing": sorted({s for _, s in gone}), "listed": sorted(set(names))[:4], "changed": (cna.get("providerMetadata") or {}).get("dateUpdated")})
    out["reads"].append({"read": f"{name}: {len(listed)} CVE records", "seconds": seconds, "bytes": None, "gzip": None})
    out["kinds"][f"left out, {name}"] = {"looked_at": len(listed) - unread, "unread": unread, "no_nvd_product_list": len(rows) - len(listed), "hits": len(hits),
                                       "examples": sorted(hits, key=lambda h: str(h["changed"]))[:12], "newest": sorted(hits, key=lambda h: str(h["changed"]))[-5:]}


def vectors(rows, name):
    """The maker's CVSS 3.1 vector against NVD's own, both as the NVD record holds them."""
    both, hits = 0, []
    for r in rows:
        m = (r.get("metrics") or {}).get("cvssMetricV31") or []
        own = [x["cvssData"]["vectorString"] for x in m if x.get("type") == "Primary" and x.get("source") == "nvd@nist.gov"]
        maker = [x["cvssData"]["vectorString"] for x in m if x.get("source") == r.get("sourceIdentifier")]
        if own and maker:
            both += 1
            if own[0] != maker[0]:
                hits.append({"cve": r["id"], "maker": maker[0], "nvd": own[0], "published": r["published"][:10]})
    out["kinds"][f"disagree on CVSS, {name}"] = {"looked_at": both, "one_side_only": len(rows) - both, "hits": len(hits), "examples": hits[:6]}


def main():
    delta = step("delta", lambda: get(DELTA, "CVE Program delta"))
    if delta:
        out["kinds"]["new"] = {"at": delta["fetchTime"], "new": len(delta["new"]), "updated": len(delta["updated"])}
    kev = step("kev", lambda: get(KEV, "CISA KEV feed"))
    if kev:
        kev = {v["cveID"]: v for v in kev["vulnerabilities"]}
        out["kinds"]["exploited"] = {"entries": len(kev), "last_14_days": sum(v["dateAdded"] >= (NOW - timedelta(days=14)).date().isoformat() for v in kev.values())}
    gone = step("withdrawn", lambda: get("https://api.github.com/advisories?is_withdrawn=true&sort=updated&per_page=100", "GitHub withdrawn", token=True))
    if gone:
        since = (NOW - timedelta(days=30)).isoformat()
        out["kinds"]["withdrawn"] = {"listed": len(gone), "last_30_days": sum((g.get("withdrawn_at") or "") >= since[:19] for g in gone),
                                     "examples": [{"id": g["ghsa_id"], "at": g.get("withdrawn_at"), "what": g["summary"][:90]} for g in gone[:4]]}
    known = step("nvd kev", lambda: nvd("hasKev", "NVD, all KEV entries"))
    if known and kev:
        settled = (NOW - timedelta(days=3)).date().isoformat()
        both = [r for r in known if r["id"] in kev and kev[r["id"]]["dateAdded"] < settled]
        for name, a, b in (("due date", "dueDate", "cisaActionDue"), ("date added", "dateAdded", "cisaExploitAdd"), ("required action", "requiredAction", "cisaRequiredAction")):
            hits = [{"cve": r["id"], "cisa": squash(kev[r["id"]][a])[:160], "nvd": squash(r.get(b))[:160], "added": kev[r["id"]]["dateAdded"]} for r in both if squash(kev[r["id"]][a]) != squash(r.get(b))]
            out["kinds"][f"disagree with CISA on {name}"] = {"looked_at": len(both), "hits": len(hits), "examples": hits[:8]}
        out["kinds"]["in KEV, not in NVD's KEV list"] = {"looked_at": len(kev), "hits": len(set(kev) - {r["id"] for r in known}), "examples": sorted(set(kev) - {r["id"] for r in known})[:8]}
        states = {}
        for r in known:
            states[r["vulnStatus"]] = states.get(r["vulnStatus"], 0) + 1
        waiting = sorted((r for r in known if r["vulnStatus"] not in {"Analyzed", "Modified"}), key=lambda r: r["published"])
        out["kinds"]["quiet"] = {"looked_at": len(known), "states": states, "hits": len(waiting),
                                 "examples": [{"cve": r["id"], "status": r["vulnStatus"], "published": r["published"][:10], "added": r.get("cisaExploitAdd")} for r in waiting[:8]]}
        vectors(known, "KEV")
        step("left out kev", lambda: left_out(known, "KEV"))
    time.sleep(6.5)
    span = f"lastModStartDate={(NOW - timedelta(days=4)).strftime('%Y-%m-%dT%H:%M:%S.000Z')}&lastModEndDate={NOW.strftime('%Y-%m-%dT%H:%M:%S.000Z')}"
    fresh = step("nvd recent", lambda: nvd(span, "NVD, changed in four days"))
    if fresh:
        vectors(fresh, "changed in four days")
        step("left out recent", lambda: left_out(fresh, "changed in four days"))
    print("MEASURE-BEGIN"); print(json.dumps(out, indent=1, ensure_ascii=False)); print("MEASURE-END")


main()
