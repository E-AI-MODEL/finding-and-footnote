"""Runs the protocol in README.md. Needs `gh`. Usage: measure.py ADVISORIES OLD_TREE NEW_TREE WORK_DIR ENGINE [RESULT_OF_AN_EARLIER_ROUND]"""
import hashlib, importlib, json, os, pathlib, subprocess, sys, time, types, urllib.request

ADV, OLD, NEW, WORK, ENGINE = map(pathlib.Path, sys.argv[1:6])
HERE, KNOWN_CASE = pathlib.Path(__file__).parent, "CVE-2026-143945"
(WORK / "raw").mkdir(parents=True, exist_ok=True)
sha = lambda s: hashlib.sha256(s.encode()).hexdigest()


def search(q, sort=None, n=100):
    """One reply per question, kept on disk. None when it failed."""
    f = WORK / "raw" / f"{sha(f'{q}|{sort}|{n}')[:24]}.json"
    if not f.exists():
        for wait in (0, 20, 60):
            time.sleep(wait or 2.1)
            r = subprocess.run(["gh", "api", "-X", "GET", "search/issues", "-f", f"q={q} is:public", "-F", f"per_page={n}", *(["-f", f"sort={sort}"] if sort else [])], capture_output=True, text=True)
            if r.returncode == 0:
                f.write_text(r.stdout)
                break
            print("failed", q, r.stderr.strip()[:160], flush=True)
        else:
            return None
    return json.loads(f.read_text())


def candidates():
    out = {}
    for p in ADV.glob("**/GHSA-*.json"):
        d = json.loads(p.read_text())
        cves = [a for a in d.get("aliases", []) if a.startswith("CVE-")]
        if cves and not d.get("withdrawn") and "2026-10-01" <= d["published"][:10] <= "2026-12-18" and (d.get("database_specific") or {}).get("severity") in ("HIGH", "CRITICAL") and cves[0] != KNOWN_CASE:
            out[cves[0]] = d["id"]
    return sorted(out, key=lambda c: sha(f"which-projects|{c}")), out


def choose():
    order, ids = candidates()
    many, few, walked = [], [], []
    if len(sys.argv) > 6:                      # a second round goes on where the first one stopped
        earlier = {c for c, _ in json.loads(pathlib.Path(sys.argv[6]).read_text())["chosen"]["walked"]}
        order = [c for c in order if c not in earlier]
    for cve in order[:200]:
        d = search(f'"{cve}" is:issue -org:E-AI-MODEL', n=20)
        total = d["total_count"] if d else None
        walked.append([cve, total])
        if total and total > 20 and len(many) < 5:
            many.append(cve)
        elif total and total <= 20 and len(few) < 5:
            few.append(cve)
        if len(many) == len(few) == 5:
            break
    return {"population": len(ids), "walked": walked, "many": many, "few": few}


def record(cve):
    n = cve.split("-")
    try:
        with urllib.request.urlopen(f"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{n[1]}/{n[2][:-3]}xxx/{cve}.json", timeout=30) as r:
            return json.load(r)
    except Exception as e:
        print("no record", cve, e)
        return None


def load(tree):
    for m in [m for m in sys.modules if m.split(".")[0] == "sil_explorer"]:
        del sys.modules[m]
    sys.path.insert(0, str(tree / "backend"))
    try:
        return importlib.import_module("sil_explorer.agent_downstream")
    finally:
        sys.path.pop(0)


def pick(module, cve, doc):
    """The projects that this version follows, and all it could choose from. Its own code does the choosing."""
    r, picked, pool = types.SimpleNamespace(cve=cve, limits=[], missed=[], note=lambda *a: None), [], set()

    class T(module.Follow):
        def get(self, path, params=()):
            assert path == "/search/issues", path
            p = dict(params)
            return None, search(p["q"], p.get("sort"), p["per_page"])

        def search(self, kind, *a):
            rows, more = super().search(kind, *a)
            if not a:
                pool.update(x["repo"] for x in rows)
            return rows, more

        def thread(self, repo, issues, pulls):
            picked.append(repo)

    T(r, module.fixed_versions(doc))
    return picked, pool, r.missed


def facts(cve, repo):
    base, out = f'"{cve}" repo:{repo} ', {}
    for name, q in (("merged", "is:pr is:merged"), ("completed", "is:issue reason:completed"), ("linked", "is:issue linked:pr")):
        d = search(base + q)
        out[name] = None if d is None else d["total_count"]
        if name == "merged" and d:
            out["merged_by_bot"] = sum((i.get("user") or {}).get("type") == "Bot" for i in d["items"])
    return out


def main():
    os.environ["NGBSE_ROOT"] = str(ENGINE)
    chosen, rows = choose(), []
    print(json.dumps({k: chosen[k] for k in ("population", "many", "few")}), "walked", len(chosen["walked"]), flush=True)
    old, new = load(OLD), load(NEW)
    assert str(OLD) in old.__file__ and str(NEW) in new.__file__
    for group in ("many", "few"):
        for cve in chosen[group]:
            doc = record(cve)
            a, _, m1 = pick(old, cve, doc)
            b, pool, m2 = pick(new, cve, doc)
            arms = {"old": a, "new": b, "hash": sorted(pool, key=lambda r: sha(f"{cve}|{r}"))[:3]}
            seen = {r: facts(cve, r) for r in dict.fromkeys(x for v in arms.values() for x in v)}
            rows.append({"cve": cve, "group": group, "record_read": doc is not None, "missed": {"old": m1, "new": m2}, "pool": len(pool), "arms": arms, "facts": seen})
            print(cve, group, arms, flush=True)
    acted = lambda f: any(f[k] for k in ("merged", "completed", "linked"))
    issue = lambda f: any(f[k] for k in ("completed", "linked"))
    count = lambda arm, test, rs=rows: sum(bool(test(r["facts"][x])) for r in rs for x in r["arms"][arm])
    total = {arm: {"followed": sum(len(r["arms"][arm]) for r in rows), "acted": count(arm, acted), "issue_facts": count(arm, issue),
                   "only_merged_by_bot": count(arm, lambda f: not issue(f) and f["merged"] and f["merged"] == f.get("merged_by_bot")),
                   "failed_requests": sum(v is None for r in rows for x in r["arms"][arm] for v in r["facts"][x].values()),
                   **{g: count(arm, acted, [r for r in rows if r["group"] == g]) for g in ("many", "few")}} for arm in ("old", "new", "hash")}
    diff = [count("new", acted, [r]) - count("old", acted, [r]) for r in rows]
    better, worse = sum(d > 0 for d in diff), sum(d < 0 for d in diff)
    rule = {"1_three_more": total["new"]["acted"] - total["old"]["acted"] >= 3, "2_better_on_more": better > worse,
            "3_issue_facts": total["new"]["issue_facts"] >= total["old"]["issue_facts"], "4_above_hash": total["new"]["acted"] > total["hash"]["acted"]}
    out = {"chosen": chosen, "rows": rows, "totals": total, "better": better, "worse": worse, "same": len(diff) - better - worse, "rule": rule, "clearly_better": all(rule.values())}
    (HERE / ("result-2.json" if len(sys.argv) > 6 else "result.json")).write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps({k: out[k] for k in ("totals", "better", "worse", "same", "rule", "clearly_better")}, indent=1))


main()
