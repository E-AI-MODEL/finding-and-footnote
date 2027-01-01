"""Question-driven research on the native SIL pipeline.

QuestionPipeline subclasses the unchanged upstream Pipeline. It keeps the
ledger, gap engine, seed planner, discovery contract, lineage comparison,
Blindspot review and outputs. It replaces only how round 1 starts (from the
interpreted question instead of a blind window sweep) and adds:

  * an explicit host allowlist in front of the pinned transport;
  * three bounded routes: the KEV entry of one CVE across mirror versions,
    GitHub advisories for one CVE, and an NVD keyword listing;
  * hooks for real progress reporting and cancellation.

No dossier case, register row or fixture is read here.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from . import use_ngbse
from . import agent_docs as D
from . import external_sources as X
from . import early, fixes
from . import gold
from .reading import Reader, in_bursts, note_nvd, read_once_per_head
from . import nuggets
from . import receivers
from . import replies
from . import silence
from .inquiry import BUDGET as INQUIRY_BUDGET

ROOT, SIL = use_ngbse()

import sil_pipeline as P  # noqa: E402
import sil_sources as S  # noqa: E402
import sil_freshness as F  # noqa: E402
from ngbse import discovery  # noqa: E402
from ngbse.discovery_contract import source_candidate_id  # noqa: E402
from ngbse.public_transport import ApiReply, api_request  # noqa: E402

ALLOWED_HOSTS = frozenset({"api.github.com", "raw.githubusercontent.com", "api.osv.dev", "services.nvd.nist.gov",
                           "cveawg.mitre.org", "api.first.org", "www.cisa.gov"}) | X.HOSTS
BUDGETS = {"max_rounds": 3, "max_actions": 70, "max_searches": 10, "max_requests": 110, "max_model_calls": 0,
           "max_runtime_seconds": 270, "max_tasks_per_round": 24, "initial_advisories": 6, "history_lookups": 4,
           "issue_reads_per_search": 2, "stop_after_empty_rounds": 1, "max_relation_claims": 20, "kev_versions": 4,
           "kev_max_changes": 6, "kev_followups": 3, "downstream_issue_reads": 3, "cna_listing": 10, "cna_followups": 2,
           "publication_reads": 0, "publication_followups": 2, "whole_histories": 1}      # only Discovery reads the publications
# Nuggets shows the news first and then follows it over the chain. The news keeps the old limits, so the second part never delays it.
NEWS_BUDGET = {"max_requests": 170, "max_actions": 170, "max_runtime_seconds": 210, "max_tasks_per_round": 60}
KEPT_FOR_CHAIN = {"actions": 60, "requests": 60, "seconds": 90}
BACK_CHECKED = 4         # older corrections looked up in NVD
INQUIRY_WINDOWS = {(1, h) for h in range(1, 24)} | {(d, None) for d in (1, 3, 7, 30)}      # days, and hours when the period is shorter than a day
NEWEST_CVES = ("raw.githubusercontent.com", "/CVEProject/cvelistV5/main/cves/delta.json")
NVD_SAMPLE = 10
NEWEST_FOLLOWED = 2      # each one costs a slow NVD request; the run has a time limit
ORIGIN_LOOKUPS = 2       # advisories whose new references are looked up in the CVE record; three requests each
MAX_BISECT = 9
# Discovery used all its room and then could not ask whether others already know a finding. This much is kept for that.
KEPT_FOR_CHECKS = {"actions": 5, "requests": 5, "seconds": 15}
# Earlier mirror versions read when an entry is missing from the current one. Each is a full catalogue file, so the
# longer walk is kept for questions about status or about CISA itself.
KEV_LOOKBACK, KEV_LOOKBACK_ASKED = 3, 8
# A question about one field or about named publications starts only the routes that can answer it.
FOCUS_GROUPS = {"deadline": {"cisa", "nvd", "issues"}, "instruction": {"cisa", "nvd"},
                "versions": {"cve", "nvd", "github", "osv"}, "severity": {"cve", "nvd", "github", "osv", "epss"},
                "status": {"cve", "nvd", "github", "osv", "cisa"}}
ALL_GROUPS = {"cisa", "nvd", "cve", "github", "osv", "issues"}
FOCUS_GROUPS["exploited"] = ALL_GROUPS      # about which records, not about one field of them


def wanted_groups(scope):
    named = set(scope.get("publishers") or [])
    focus = scope.get("focus") or []
    if len(named) >= 2:
        groups = set(named)
    elif focus:
        groups = set().union(*(FOCUS_GROUPS[f] for f in focus)) | named
    else:
        groups = set(ALL_GROUPS) | named
    if groups & set(X.PUBLISHERS):
        groups.add("cve")  # obtain record date and advisory references for exact adapter routes
    if "issues" in groups:
        groups.add("cisa")            # a GitHub issue is compared with the catalogue entry it names
    return groups
SEARCH_KINDS = {"search", "kev", "cna", "nvd-keyword", "ghsa-for-cve", "ghsa-for-package"}
KEYWORD_RECORDS = 3      # a product or package name is followed into at most this many records


# One file of each of these repositories may be read, and only at the address that belongs to the record.
EXACT_FILES = {"/canonical/ubuntu-security-notices/": X.allowed, f"/{receivers.SCANNER_REPO}/": lambda host, path, params: receivers.scanner_allowed(path, params)}


def guarded_transport(method, host, path, **kw):
    """Only GET, only reviewed hosts. Everything else is refused before DNS."""
    exact = X.allowed if host in X.HOSTS else next((rule for start, rule in EXACT_FILES.items() if host == "raw.githubusercontent.com" and path.startswith(start)), None)
    if method != "GET" or host not in ALLOWED_HOSTS or (exact and not exact(host, path, kw.get("params", ()))):
        return ApiReply("blocked", detail="destination not on the SIL Explorer allowlist")
    if (host, path) in X.INDEX_PATHS:
        return X.index_transport(host, path, **kw)
    return api_request(method, host, path, **kw)


@dataclass(frozen=True)
class HourWindow(F.Window):
    """A period shorter than a day. The engine counts whole days; everything it reads goes through start."""
    hours: int = 12

    def __post_init__(self):
        super().__post_init__()
        if type(self.hours) is not int or not 1 <= self.hours < 24 or self.days != 1:
            raise ValueError("Hours must lie inside one day")

    @property
    def start(self):
        return self.reference - timedelta(hours=self.hours)

    @property
    def priority_start(self):
        return self.start

    def manifest(self):
        return {**super().manifest(), "window_hours": self.hours}


class Hooks:
    def phase(self, name, detail=None):
        pass

    def cancelled(self):
        return False

    def progress(self, pipeline):
        pass

    def step(self, pipeline, host, path, params):
        """A request to a source starts now."""

    def news(self, pipeline):
        """A part of the news is ready, while the rest is still being read."""


def listing_priority(rep):
    f = rep.fields
    if rep.origin == "cisa-kev":
        return not any(not f.get(key) for key in ("due_date", "required_action", "product"))
    return not (f.get("cisa_exploit_add") or not f.get("cpe_criteria") or not f.get("cwes"))


def build_config(scope, budgets=None):
    cfg = P.load_config(SIL / "sil-config.json")
    cfg["budgets"] = {**cfg["budgets"], **BUDGETS, **(budgets or {})}
    cfg["allowed_categories"] = sorted((set(cfg["allowed_categories"]) - {"exa", "firecrawl", "web-document"}) | {"nvd-keyword"})
    cfg["reproduction"] = []      # dossier re-checks never run for a user question
    cfg["cna_sources"] = []
    # Every CVE is published here. Read as a party that takes data over, one bulk commit became hundreds of changes.
    cfg["publisher_repos"] = [*cfg["publisher_repos"], "CVEProject/cvelistV5"]
    cfg["initial_searches"] = 4 if scope["mode"] == "inquiry" else 0
    if scope["mode"] == "inquiry":
        hours = scope.get("window_hours")
        if (type(scope.get("window_days")) is not int or (hours is not None and type(hours) is not int)
                or (scope.get("window_days"), hours) not in INQUIRY_WINDOWS):
            raise ValueError("Inquiry window must be 1 to 24 hours, or 3, 7 or 30 days")
        cfg["budgets"].update(INQUIRY_BUDGET)
    if scope["mode"] == "nuggets":
        if scope.get("window_days") != 3 or not all(S.CVE.fullmatch(i) for i in scope["identifiers"]) or len(scope["identifiers"]) > 1:
            raise ValueError("Nuggets reads three days, or one CVE")
        cfg["budgets"].update(NEWS_BUDGET)
    days = scope.get("window_days")
    if isinstance(days, int) and not isinstance(days, bool) and 1 <= days <= 90:
        cfg["window"] = {"days": days, "priority_days": min(days, cfg["window"]["priority_days"])}
    # The journal keeps the interpreted scope, not the user's raw wording.
    cfg["question"] = ("Question-driven SIL research. Mode: " + scope["mode"] + ". Identifiers: "
                       + (", ".join(scope["identifiers"]) or "none") + ". Fields of interest: "
                       + (", ".join(scope["focus"]) or "not specified") + ". Keywords: "
                       + (", ".join(scope["keywords"]) or "none") + ". Publications named: "
                       + ((" -> " if scope.get("directed") else ", ").join(scope.get("publishers") or []) or "none") + ".")
    cfg["scope"] = cfg["scope"] + " Hosts limited to: " + ", ".join(sorted(ALLOWED_HOSTS)) + "."
    return cfg


OWN = "-org:E-AI-MODEL"         # the owner of this app and of NGBSE


class Awake:
    """Tells how long this device slept. A phone stops the page when somebody opens another app or locks it, and the clock goes on. No step of a
    run takes longer than a minute: a request ends after 25 seconds, and once more through another route. What lies above that was a pause."""
    STEP = 60.0

    def __init__(self):
        self.last, self.slept = time.monotonic(), 0.0

    def mark(self):
        """Called at every step. Returns True when the device slept since the step before."""
        now = time.monotonic()
        pause = now - self.last - self.STEP
        self.last = now
        if pause > 0:
            self.slept += pause
        return pause > 0


class QuestionPipeline(P.Pipeline):
    def __init__(self, scope, run_dir, *, hooks=None, transport=None, budgets=None, previous=None, **kw):
        self.scope = scope
        self.hooks = hooks or Hooks()
        self.was_cancelled = False
        self.following = False   # Nuggets: the news is in, the chain behind it comes next
        self.judging = False     # the research is done; what was kept for the counter-checks may be used
        self.kev_brackets = {}
        self.keyword_fallback = False
        self.external_checks = []
        self.agent_pages = {}
        self.inquiry_subjects = set()
        self.origins_asked = set()
        self.silences = {}      # CVE record -> what its product list leaves out without any change
        self.matched = 0        # how many records a product or package search matched at the sources
        self.awake = Awake()
        self.out_of_time = False      # something was left unread because the time was over
        self.given = transport or guarded_transport
        underlying = replies.checked(self.given)
        deadline = time.monotonic() + INQUIRY_BUDGET["max_runtime_seconds"] if scope["mode"] == "inquiry" else None

        def request(method, host, path, **kwargs):
            self.awake.mark()
            if deadline is not None and time.monotonic() >= deadline + self.awake.slept:
                self.out_of_time = True
                return ApiReply("budget_exhausted", detail="Inquiry runtime budget exhausted")
            reply = underlying(method, host, path, **kwargs)
            # A pause breaks the request that was on its way. That says nothing about the source, so it is asked once more.
            return underlying(method, host, path, **kwargs) if self.awake.mark() and reply.status == "unreachable" else reply
        super().__init__(build_config(scope, budgets), run_dir, transport=request,
                         arm="ngbse", previous=previous, **kw)
        read_once_per_head(self.ledger)
        if scope["mode"] == "nuggets":
            in_bursts(self.fetcher)
        else:
            note_nvd(self.fetcher)
        get = self.fetcher.get

        def told(host, path, params=(), **kwargs):
            self.hooks.step(self, host, path, params)
            if path.startswith("/search/"):
                # What this project writes about a finding is no other party that knows it, and no source.
                params = [(k, f"{v} {OWN}" if k == "q" and OWN[5:] not in str(v) else v) for k, v in params]
            return get(host, path, params, **kwargs)
        self.fetcher.get = told

    # ------------------------------------------------------------------ setup and control
    def _start(self, previous):
        cfg = self.cfg
        hours = self.scope.get("window_hours")
        if hours:
            self.window = HourWindow(self.window.reference, 1, 1, hours)
            self.since = self.window.start.date().isoformat()
        scope = (cfg["scope"] + " Frozen window " + self.window.start.isoformat() + " .. "
                 + self.window.reference.isoformat() + f" ({f'{hours} h' if hours else f'{self.window.days} d'}). Arm: {self.arm}.")
        self.ledger.append("run", "run_started", {"question": cfg["question"], "scope": scope,
                                                  "max_calls": cfg["budgets"]["max_actions"], "mode": "live"})
        providers = sorted(set(cfg["allowed_categories"]) & (P.SEARCH_PROVIDERS | {"nvd-keyword"}))
        discovery.configure(self.ledger, providers=providers, max_searches=cfg["budgets"]["max_searches"])
        if previous:
            self.take_along(Path(previous))
        self._save()

    def take_along(self, previous):
        """The engine's own carry. Files that cannot be read cost the earlier questions, never the run."""
        try:
            self._carry_in(previous)
        except Exception as exc:  # noqa: BLE001  the files come from the visitor's own storage
            self.carry, self.expired, self.reported_before = {}, {}, {}
            self.negatives.append({"kind": "carry_unavailable", "detail": f"the questions of the earlier run could not be read ({type(exc).__name__})"})

    def runtime_left(self):
        self.awake.mark()
        return super().runtime_left() + self.awake.slept

    def can_act(self, searches=False):
        if self.hooks.cancelled():
            self.was_cancelled = True
            return False
        if self.scope["mode"] not in {"inquiry", "nuggets"}:
            return super().can_act(searches)
        if self.judging:
            return super().can_act()        # these checks do not use the engine's search contract
        st, kept = self.budget_state(), {k: self.kept(k) for k in KEPT_FOR_CHECKS}
        if self.runtime_left() <= kept["seconds"]:
            self.out_of_time = True
            return False
        return (st["actions_used"] < st["actions_max"] - kept["actions"] and st["requests_used"] < st["requests_max"] - kept["requests"]
                and (not searches or st["searches_used"] < st["searches_max"]))

    def stopped_by(self):
        """Which limit ended the reading of sources: a run can run out of time with requests left."""
        return ("request" if self.fetcher.requests >= self.fetcher.max_requests - self.kept("requests")
                else "time" if self.runtime_left() <= self.kept("seconds") else "action")

    def kept(self, what):
        if self.judging or self.scope["mode"] not in {"inquiry", "nuggets"}:
            return 0
        return (KEPT_FOR_CHECKS if self.scope["mode"] == "inquiry" or self.following else KEPT_FOR_CHAIN)[what]

    def _save(self):
        super()._save()
        self.hooks.progress(self)

    def ballm(self, current):
        if not self.model_log:
            self.model_log.append({"round": self.round, "called": False, "status": "not_configured",
                                   "detail": "no model is configured for SIL Explorer runs; nothing was substituted"})
        return []

    def detect_revisions(self):
        self.hooks.phase("comparing")
        for key, versions in self.obs.items():
            if key[1] in P.REVISION_CHANNELS:
                # Two routes can read the same file version. Counted twice, the two newest versions look equal and a change is lost.
                once = {}
                for v in versions:
                    once.setdefault((v.get("version_at"), (v.get("meta") or {}).get("commit")), v)
                versions[:] = once.values()
        super().detect_revisions()
        self.ask_origin()

    def compare(self):
        super().compare()
        silence.note(self)

    def _tasks_for(self, gap, s, basis):
        """A silent gap asks its own questions; every other gap keeps the engine's."""
        told = next((s["claims"][r]["statement"] for r in gap.basis if r in s["claims"]), "") if gap.type == "claim_evidence" else ""
        if not told.startswith(silence.PREFIX):
            return super()._tasks_for(gap, s, basis) + ([] if self.scope.get("publishers") else receivers.scanner_task(gap, s, basis))
        row = next((r for r in self.silences.values() if told == f"{silence.PREFIX} {silence.statement(r)}"), None)
        # The app itself offers "<CVE> affected versions" as the follow-up of a silent gap, so that question has to ask on too.
        if row is None or not ("issues" in wanted_groups(self.scope) or silence.asked_about(self.scope)):
            return []
        return silence.follow_up(row["record"], row["listed"][0], gap.id, basis)

    def ask_origin(self):
        """An advisory gained a reference: did the CVE record gain the same one shortly before? explain() reads the answer."""
        if self.scope["focus"] or "cve" not in wanted_groups(self.scope):
            return
        for key, rev in self.revisions.items():
            cve = self.alias.get(rev["identifier"])
            if (rev.get("channel") != "advisory-db-git" or not rev.get("added_references") or not cve or not S.CVE.fullmatch(cve)
                    or key in self.origins_asked or len(self.origins_asked) == ORIGIN_LOOKUPS):
                continue
            self.origins_asked.add(key)
            self.pending.append({"kind": "lookup", "route": "cve-history", "target": f"{cve}@{rev['version_at']}", "priority": 1, "explains": rev["observations"],
                                 "reason": "Did the CVE record gain the same reference before the advisory did?"})

    def _linked_records(self, ident, added_refs, date, obs_ids):
        # Reference URLs are untrusted source content. Upstream assumes https:// here; anything else is
        # recorded as not followed instead of being parsed.
        safe = [u for u in added_refs if isinstance(u, str) and re.match(r"https://[^/\s]+/", u + "/")]
        if len(safe) != len(added_refs):
            self.negatives.append({"kind": "reference_not_followed", "identifier": ident,
                                   "detail": f"{len(added_refs) - len(safe)} added reference(s) without an https address"})
        return super()._linked_records(ident, safe, date, obs_ids)

    def run(self, max_rounds=None):
        return self.news() if self.scope["mode"] == "nuggets" else super().run(max_rounds)

    def news(self):
        """The news in two steps, and then the chain behind it. What is used in attacks or has just been published is shown at once."""
        later = []

        def look(step):
            step()
            now = [t for t in self.pending if t.get("route") in {"cve", "cve-history"}]
            later.extend(t for t in self.pending if t not in now)
            self.pending = []
            self.run_tasks(now)
            fixes.listing(self)
            fixes.explain(self)
            self._save()
            self.hooks.news(self)
        self.round = 1
        self.hooks.phase("searching")
        if self.scope["identifiers"]:
            look(lambda: self.news_of_one(self.scope["identifiers"][0]))
        else:
            look(lambda: early.notice(self))
            look(lambda: (early.ask_lists(self), fixes.notice(self, quick=True)))
            early.ask_heard(self)
        self.following = True
        self.follow_the_news(later)
        self.stop_reason = "news_read" if self.can_act() else "budget_or_runtime"
        return self.finalize()

    def follow_the_news(self, later):
        """Who took the news over, and who still has the old value? First what the quick steps left for later, a correction before an attack.
        Then the engine's own gaps: a changed version list asks the scanner data, a silent gap its own questions. The other questions of the
        gaps belong to a Signal Trace; they are named as not followed and never as answered."""
        self.hooks.phase("comparing")
        one = self.scope["identifiers"][:1]
        older = one or fixes.look_back(self)
        named = {r["record"] for r in fixes.rows(self.ledger.read()["state"], self.dir / "captures")}
        ask = [{"kind": "lookup", "route": "nvd", "target": c, "priority": 0, "reason": "Did NVD take the correction over?"} for c in older[:BACK_CHECKED]]
        done, late = self.run_tasks([*ask, *({**t, "priority": 1 if t["target"] in named else 2} for t in later)])
        self.detect_revisions()
        self.compare()
        self.explain()
        self.round = 2
        plan, _, tasks, decisions = self.derive_tasks()
        # Only a correction that is older than the time a copy gets can be missing somewhere, so the scanner data is asked about those.
        ours = [{**t, "order": older.index(t["target"])} for t in tasks if t["kind"] == "scanner-data" and t["target"] in older]
        revisit = self.carry_reassess(fill=self.carry_left())[:self.carry_left()] if one and self.carry else []
        asked, left = self.run_tasks([*ours, *(t for t in tasks if t.get("silent")), *revisit])
        receivers.ask_detections(self, *(one or ["recent"]))
        self.pending = []
        left += [self._task_label(t, "kept_for_trace") for t in tasks if t["kind"] != "scanner-data" and not t.get("silent")]
        self.agenda.append({"round": self.round, "plan_id": plan["plan_id"], "gap_decisions": decisions, "executed": done + asked, "deferred": late + left})
        self._save()

    def news_of_one(self, cve):
        self.track(cve, "named in the question")
        self.pending += [{"kind": "lookup", "route": r, "target": cve, "priority": 0, "reason": "What does the record say now, and what did it say before?"} for r in ("cve", "cve-history", "nvd")]
        fixes.ask_one(self, cve)
        early.ask_one(self, cve)

    def finalize(self):
        if self.scope["mode"] == "nuggets":
            if self.was_cancelled:
                self.stop_reason = "cancelled"
            else:
                self.judging = True
                fixes.ask_own(self)
                fixes.collect(self)
                gold.collect(self)
            self.hooks.phase("checking")
            return super().finalize()
        if self.was_cancelled:
            self.stop_reason = "cancelled"
        elif self.stop_reason == "budget_or_runtime":
            st = self.budget_state()
            self.stop_reason = ("runtime_budget" if self.runtime_left() <= self.kept("seconds") else
                                "request_budget" if st["requests_used"] >= st["requests_max"] - self.kept("requests") else "action_budget")
        if not self.was_cancelled:
            fixes.listing(self)         # before the slow sources: what CISA has goes on every card
            self.external_checks = X.collect(self)
            self.judging = True
            fixes.ask_own(self)
            fixes.collect(self)
            fixes.explain(self)
            gold.collect(self)          # judged after the research, so it never steers it
            nuggets.collect(Reader(self))
        self.hooks.phase("checking")
        return super().finalize()

    # ------------------------------------------------------------------ round 1 from the question
    def initial_tasks(self):
        sc, tasks = self.scope, []
        if sc["mode"] == "inquiry":
            return [{"kind": D.GROUP, "target": "agent-pages", "priority": 0, "reason": "Fixed public pages with the rules for AI agents"},
                    {"kind": "inquiry-kev", "target": "recent-catalogue-entries", "priority": 0, "reason": "Recent dated additions to the official KEV feed"},
                    {"kind": "inquiry-nvd", "target": "recent-analyzed-records", "priority": 0, "reason": "Bounded sample of recently modified NVD records"},
                    {"kind": "detections", "target": "recent", "priority": 2, "reason": "For which vulnerabilities did publishers of detection rules propose a rule?"}] + super().initial_tasks()
        focus = set(sc["focus"])
        for ident in sc["identifiers"]:
            self.track(ident, "named in the question")
            if S.CVE.fullmatch(ident):
                tasks += self._cve_tasks(ident, focus, priority=0, groups=wanted_groups(sc))
                if not focus and "cve" in wanted_groups(sc):
                    tasks.append({"kind": "detections", "target": ident, "priority": 2, "reason": "Did publishers of detection rules and checks take it up?"})
                    tasks.append({"kind": "later-fixes", "target": ident, "priority": 1, "reason": "Is it used in attacks according to other lists, and was the fix enough according to later records?"})
            else:
                tasks.append({"kind": "lookup", "route": "advisory", "target": ident, "priority": 0,
                              "reason": "advisory named in the question"})
                tasks.append({"kind": "lookup", "route": "osv", "target": ident, "priority": 1,
                              "reason": "OSV representation of the advisory named in the question"})
                tasks.append({"kind": "search", "provider": "github-issues", "query": f'"{ident}"', "basis": ["run"],
                              "purpose": "downstream", "since": False, "priority": 2,
                              "reason": "public issues that name the advisory"})
        if sc["mode"] == "keyword":
            # A product or package name stays with that product: no sweep of unrelated recent changes is started.
            package = sc.get("package")
            words = [package["name"]] if package else sc["keywords"]
            tasks.append({"kind": "nvd-keyword", "target": " ".join(words), "query": " ".join(words),
                          "priority": 0, "reason": "records that match the product or package named in the question"})
            if package or len(words) == 1:
                tasks.append({"kind": "ghsa-for-package", "target": words[0], "ecosystem": (package or {}).get("ecosystem"),
                              "priority": 0, "reason": "GitHub advisories that affect the package named in the question"})
        if "exploited" in focus:
            tasks.append({"kind": "inquiry-kev", "target": "recent-catalogue-entries", "priority": 0,
                          "reason": "Recent dated additions to the official KEV feed"})
        if sc["mode"] == "topic":
            if not focus or focus & {"deadline", "instruction", "status"}:
                tasks.append({"kind": "kev", "priority": 0, "target": "kev-history",
                              "reason": "revisions of existing KEV entries in the mirror history"})
            if not focus or focus & {"versions", "severity", "status"}:
                tasks.append({"kind": "search", "provider": "github-advisory-repo", "priority": 0,
                              "query": f"repo:github/advisory-database modified advisory files since {self.window.priority_start.date().isoformat()}",
                              "basis": ["run"], "reason": "revisions of existing advisories in the publisher's history", "purpose": "repo-changes"})
        return tasks

    def _cve_tasks(self, cve, focus, priority, groups=None):
        groups = ALL_GROUPS if groups is None else groups
        out = [{"kind": "lookup", "route": route, "target": cve, "priority": priority, "reason": why}
               for group, route, why in (("cve", "cve", "CVE Program record of the identifier"),
                                         ("nvd", "nvd", "NVD record of the identifier"),
                                         ("cve", "cve-history", "two dated versions of the CNA record"),
                                         ("nvd", "nvd-history", "dated NVD change records"),
                                         ("osv", "osv", "OSV record under the CVE identifier, if one exists"))
               if group in groups]
        if "cisa" in groups:
            out.append({"kind": "kev-entry", "target": cve, "priority": priority,
                        "reason": "KEV entry of the identifier across mirror versions"})
        if "github" in groups:
            out.append({"kind": "ghsa-for-cve", "target": cve, "priority": priority,
                        "reason": "GitHub advisories that carry this CVE identifier"})
        if "severity" in focus or "epss" in groups:
            out.append({"kind": "lookup", "route": "epss", "target": cve, "priority": priority + 1, "reason": "EPSS series"})
        if "issues" in groups:
            out.append({"kind": "search", "provider": "github-issues", "query": f'"{cve}"', "basis": ["run"],
                        "purpose": "downstream", "since": False, "priority": priority + 2,
                        "reason": "public issues that name the identifier"})
        return out

    def execute(self, task):
        kind = task["kind"]
        if "explains" in task:
            # The gap of this change is recorded only now, at the start of the next round: the question is asked as its seed.
            state = self.ledger.read()["state"]
            refs = [o for o in task["explains"] if state["observations"].get(o, {}).get("field") == "references"]
            task = {**task, "gap_id": gold.gap_of(state, refs, "temporal_change")}
        self.hooks.phase("searching" if kind in SEARCH_KINDS else "fetching")
        if kind == "publications":
            status = super().execute(task)
            fixes.notice(self)          # stands on its own: a correction can be found also when no new record could be read
            early.notice(self)
            early.ask_lists(self)
            # What only another list or an earlier attack points at is read at once. In the round itself it would push the strongest news out,
            # and a round without any of the news would fill up with slow NVD requests.
            news = [t for t in self.pending if t.get("route") == "cve" and t.get("priority") == 1]
            self.pending = [t for t in self.pending if t not in news]
            self.run_tasks(news, cap=NEWS_BUDGET["max_tasks_per_round"])
            if not (self.publications or {}).get("read_records"):
                return self.newest_identifiers()         # the list of commits did not answer: the last update list on another host still can
            leads = {p["id"]: p["lead"] for p in self.publications["publications"]}
            self.pending.extend({"kind": "ghsa-for-cve", "target": leads[i], "priority": 1, "reason": "Does this source carry the publication yet?"} for i in self.publications["followed"])
            return status
        if kind in {"inquiry-kev", "inquiry-nvd"}:
            return self.inquiry_listing(kind)
        if kind == D.GROUP:
            return D.collect(self) if not self.agent_pages else None
        if kind == "kev-entry":
            return self.kev_entry(task["target"])
        if kind == "ghsa-for-cve":
            return self.ghsa_for_cve(task["target"])
        if kind == "scanner-data":
            return receivers.ask_scanner(self, task)
        if kind == "detections":
            return receivers.ask_detections(self, task["target"])
        if kind == "later-fixes":
            early.ask_one(self, task["target"])
            return fixes.ask_one(self, task["target"])
        if kind == "nvd-keyword":
            return self.keyword_search(task["query"])
        if kind == "ghsa-for-package":
            return self.ghsa_for_package(task["target"], task.get("ecosystem"))
        result = super().execute(task)
        if kind == "kev" and self.scope["mode"] == "inquiry":
            added = sorted({c for pair in self.kev_pairs for c in pair.get("added", []) if S.CVE.fullmatch(c)})
            for cve in added[:self.cfg["budgets"]["kev_followups"]]:
                self.track(cve, "new KEV mirror entry")
                self.pending.extend(self._cve_tasks(cve, {"severity"}, 1, {"cisa", "nvd", "cve", "epss", "issues"}))
            for cve in added[self.cfg["budgets"]["kev_followups"]:]:
                self.negatives.append({"kind": "discovery_budget_deferred", "identifier": cve, "detail": "New KEV mirror entry not followed within candidate budget"})
        if kind == "lookup" and task.get("route") == "advisory" and result:
            self._after_advisory(result[1])
        return result

    def newest_identifiers(self):
        """The CVE Program's own list of its last update. Two identifiers are followed; the rest is named as not examined."""
        key = ("inquiry-cve", "newest")
        if key in self.done or not self.can_act():
            return None
        self.done.add(key)
        host, path = NEWEST_CVES
        source = self.source(f"https://{host}{path}", "CVE Program update list", "cve-program")
        cap, new, changed = None, [], []
        try:
            cap = self.fetcher.get(host, path, accept={"text/plain"})
            if cap.status == "observed":
                doc = cap.json()
                new, changed = ([r["cveId"] for r in doc.get(k) or [] if isinstance(r, dict) and S.CVE.fullmatch(str(r.get("cveId", "")))]
                                for k in ("new", "updated"))
        except (ValueError, KeyError, TypeError, AttributeError):
            cap, new, changed = None, [], []
        listed = list(dict.fromkeys(new or changed))
        chosen, rest = listed[:NEWEST_FOLLOWED], listed[NEWEST_FOLLOWED:]
        # The query text is part of the journal, so the questions can name these identifiers from verified data.
        aid = self.reserve(source, ("Newly published CVE identifiers: " if new else "Last changed CVE identifiers: ") + (", ".join(chosen) or "none listed"))
        status, _ = self.finish(aid, ("no_result" if cap.status == "observed" else cap.status) if cap else "error", [])
        self.trace.append({"round": self.round, "task": "lookup", "route": "cve", "target": "newest identifiers", "attempt": aid,
                           "status": "observed" if chosen else status, "observations": 0, "reason": "The CVE Program's list of its last update"})
        for cve in chosen:
            self.track(cve, "newest CVE Program identifiers")
            self.pending.extend([{"kind": "lookup", "route": r, "target": cve, "priority": 1, "reason": "Does this source carry the newest identifier yet?"} for r in ("cve", "nvd", "osv")]
                                + [{"kind": "ghsa-for-cve", "target": cve, "priority": 1, "reason": "Does this source carry the newest identifier yet?"}])
        if rest:
            self.negatives.append({"kind": "discovery_sample_limit", "identifier": "CVE Program update list", "detail": f"The CVE Program listed {len(listed)} identifiers in its last update; {len(rest)} were not examined"})
        return "observed" if chosen else status

    def inquiry_listing(self, kind):
        """Two bounded public lists before native gap and seed rounds. No catalogue-wide claim."""
        key = (kind, kind)
        if key in self.done or not self.can_act():
            return None
        self.done.add(key)
        kev = kind == "inquiry-kev"
        host, path = S.KEV_FEED if kev else ("services.nvd.nist.gov", "/rest/json/cves/2.0")
        params = [] if kev else [("lastModStartDate", self.window.start.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")),
                                  ("lastModEndDate", self.window.reference.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")), ("resultsPerPage", NVD_SAMPLE)]
        source = self.source(f"https://{host}{path}", "CISA KEV feed (cisa.gov)" if kev else "NVD CVE API 2.0", "cisa-kev" if kev else "nvd")
        aid = self.reserve(source, kind)
        cap, reps = None, []
        try:
            cap = self.fetcher.get(host, path, params)
            if not kev and cap.status == "observed" and type(total := cap.json().get("totalResults")) is int and total > NVD_SAMPLE:
                # NVD lists the oldest identifiers first, so the first page of a busy window held only old records.
                last = self.fetcher.get(host, path, [*params, ("startIndex", total - NVD_SAMPLE)])
                cap = last if last.status == "observed" else cap
            if cap.status == "observed":
                doc = cap.json()
                if kev:
                    rows = [v for v in doc.get("vulnerabilities", []) if isinstance(v, dict) and S.CVE.fullmatch(str(v.get("cveID", ""))) and self.window.start.date().isoformat() <= str(v.get("dateAdded", "")) <= self.window.reference.date().isoformat()]
                    if self.scope["mode"] == "keyword":          # "Fortinet zero day" stays with that product
                        words = self.scope["keywords"]
                        rows = [v for v in rows if all(w in f"{v.get('vendorProject')} {v.get('product')} {v.get('vulnerabilityName')}".lower() for w in words)]
                    rows.sort(key=lambda v: (v["dateAdded"], v["cveID"]), reverse=True)
                    date = S.iso(doc.get("dateReleased"))
                    for row in rows[:6]:
                        if date:
                            cve = row["cveID"]
                            reps.append(S.Representation(cve, "cisa-kev", "kev-feed", f"https://{host}{path}", "CISA KEV feed (cisa.gov)", date, S.kev_fields(row), cap.sha256, cap.url, meta={"pointer": f"/vulnerabilities[cveID={cve}]"}))
                    for row in rows[6:]:
                        self.negatives.append({"kind": "discovery_budget_deferred", "identifier": row["cveID"], "detail": "Recent KEV entry outside the first six captured entries"})
                else:
                    rows = [(i, (v or {}).get("cve") or {}) for i, v in enumerate(doc.get("vulnerabilities", []))]
                    for i, row in rows[:10]:
                        cve = row.get("id", "")
                        date = S.nvd_time(row.get("lastModified"))
                        if S.CVE.fullmatch(cve) and date and row.get("vulnStatus") == "Analyzed":
                            reps.append(S.Representation(cve, "nvd", "nvd-api", f"https://nvd.nist.gov/vuln/detail/{cve}", "NVD CVE API 2.0", date, S.nvd_fields(row), cap.sha256, cap.url, published_at=S.nvd_time(row.get("published")), meta={"timezone_basis": S.NVD_TZ_BASIS, "pointer": f"/vulnerabilities/{i}/cve"}))
                    total = doc.get("totalResults")
                    if type(total) is int and total > len(rows):
                        self.negatives.append({"kind": "discovery_sample_limit", "detail": f"NVD returned {len(rows)} of {total} recently modified records; remaining records were not examined"})
        except (ValueError, KeyError, TypeError, AttributeError):
            reps = []
        status, ids = self.finish(aid, cap.status if cap else "error", reps)
        self.trace.append({"round": self.round, "task": kind, "route": "kev-feed" if kev else "nvd", "target": kind, "attempt": aid, "status": status, "observations": len(ids), "reason": "Bounded public discovery listing"})
        # Spend the same three slots on visible omissions or KEV handovers first. Keep source order within each group.
        if self.scope["mode"] == "inquiry":
            reps.sort(key=listing_priority)
        for rep in reps[:3]:
            cve = rep.identifier
            self.track(cve, kind)
            self.pending.extend(self._cve_tasks(cve, {"severity"}, 1, {"cisa", "nvd", "cve", "epss", "issues"}))
        for rep in reps[3:]:
            self.negatives.append({"kind": "discovery_budget_deferred", "identifier": rep.identifier, "detail": "Follow-up outside the three-record listing allowance"})
        return status

    def _after_advisory(self, reps):
        for rep in reps:
            self.track(rep.identifier, "advisory retrieved", published_at=rep.published_at, updated_at=rep.version_at)
            cve = rep.fields.get("cve_id")
            if cve:
                self.link_alias(rep.identifier, cve)
                self.track(cve, f"alias of {rep.identifier}")
                if self.scope["mode"] == "inquiry" and cve not in self.inquiry_subjects and len(self.inquiry_subjects) < 3:
                    self.inquiry_subjects.add(cve)
                    self.pending.extend([{"kind": "lookup", "route": "epss", "target": cve, "priority": 2, "reason": "Dated probability estimate"},
                                         {"kind": "kev-entry", "target": cve, "priority": 2, "reason": "Exact catalogue entry check"}])
                for route in ("cve", "nvd"):
                    self.pending.append({"kind": "lookup", "route": route, "target": cve, "priority": 1,
                                         "reason": f"record of the CVE that {rep.identifier} names"})
            if not rep.published_at:
                continue
            if rep.meta.get("type") == "unreviewed":
                self.lookup("history", rep.identifier, published_at=rep.published_at, reviewed=False,
                            reason="two dated versions of the unreviewed advisory")
            else:
                # Native path: expectation -> expected_temporal gap -> seed -> history lookup.
                self.register_expectation(rep)
            self.pending.append({"kind": "lookup", "route": "osv", "target": rep.identifier, "priority": 1,
                                 "reason": "OSV copy of the advisory"})

    # ------------------------------------------------------------------ added routes
    def ghsa_for_cve(self, cve):
        key = ("ghsa-for-cve", cve)
        if key in self.done or not self.can_act():
            return None
        self.done.add(key)
        listing = self.source(f"https://api.github.com/advisories#cve_id={cve}", "GitHub Advisory Database (REST API)",
                              "github-advisory-database")
        cap, reps = None, []
        try:
            cap = self.fetcher.get("api.github.com", "/advisories", [("cve_id", cve), ("per_page", 3)])
            if cap.status == "observed":
                rows = cap.json()
                if not isinstance(rows, list):
                    raise ValueError("Unexpected advisory list")
                for i, a in enumerate(rows[:3]):
                    if isinstance(a, dict) and S.GHSA.fullmatch(str(a.get("ghsa_id", ""))):
                        reps.append(S.Representation(
                            a["ghsa_id"], "github-advisory-database", "github-api",
                            "https://api.github.com/advisories/" + a["ghsa_id"], "GitHub Advisory Database (REST API)",
                            S.iso(a.get("updated_at")), S.ghsa_api_fields(a), cap.sha256, cap.url,
                            published_at=S.iso(a.get("published_at")),
                            meta={"html_url": a.get("html_url"), "type": a.get("type"), "pointer": f"/{i}"}))
        except (ValueError, KeyError, TypeError, AttributeError):
            reps = []
        if not reps:
            aid = self.reserve(listing, f"ghsa-for-cve:{cve}")
            status, _ = self.finish(aid, ("no_result" if cap.status == "observed" else cap.status) if cap else "error", [])
        else:
            status = "observed"
            for rep in reps:
                sid = self.source(rep.reference, rep.publisher, rep.origin)
                aid = self.reserve(sid, f"capture:{cap.sha256}#{rep.meta.get('pointer')}")
                self.finish(aid, "observed", [rep])
                self.done.add(("lookup", "advisory", rep.identifier))
            self._after_advisory(reps)
        self.trace.append({"round": self.round, "task": "lookup", "route": "ghsa-for-cve", "target": cve, "status": status,
                           "observations": len(reps), "capture": cap.sha256 if cap else None,
                           "reason": "GitHub advisories that carry this CVE identifier"})
        return status

    def ghsa_for_package(self, name, ecosystem=None):
        """The newest GitHub advisories that affect one named package. Nothing else is listed."""
        key = ("ghsa-for-package", name, ecosystem)
        if key in self.done or not self.can_act(searches=True):
            return None
        self.done.add(key)
        listing = self.source(f"https://api.github.com/advisories#affects={name}", "GitHub Advisory Database (REST API)",
                              "github-advisory-database")
        cap, reps = None, []
        try:
            params = [("affects", name)] + ([("ecosystem", ecosystem)] if ecosystem else []) + [("per_page", KEYWORD_RECORDS)]
            cap = self.fetcher.get("api.github.com", "/advisories", params)
            if cap.status == "observed":
                rows = cap.json()
                if not isinstance(rows, list):
                    raise ValueError("Unexpected advisory list")
                for i, a in enumerate(rows[:KEYWORD_RECORDS]):
                    if not isinstance(a, dict) or not S.GHSA.fullmatch(str(a.get("ghsa_id", ""))):
                        continue
                    # GitHub decides what "affects" means; the advisory is kept only if it names this package itself.
                    names = {str(((v or {}).get("package") or {}).get("name", "")).lower() for v in a.get("vulnerabilities") or []
                             if isinstance(v, dict)}
                    if name.lower() not in names:
                        continue
                    reps.append(S.Representation(
                        a["ghsa_id"], "github-advisory-database", "github-api",
                        "https://api.github.com/advisories/" + a["ghsa_id"], "GitHub Advisory Database (REST API)",
                        S.iso(a.get("updated_at")), S.ghsa_api_fields(a), cap.sha256, cap.url,
                        published_at=S.iso(a.get("published_at")),
                        meta={"html_url": a.get("html_url"), "type": a.get("type"), "pointer": f"/{i}"}))
        except (ValueError, KeyError, TypeError, AttributeError):
            reps = []
        if not reps:
            aid = self.reserve(listing, f"ghsa-for-package:{name}")
            status, _ = self.finish(aid, (cap.status if cap.status != "observed" else "no_result") if cap else "error", [])
        else:
            status = "observed"
            self.matched = max(self.matched, len(reps))
            for rep in reps:
                sid = self.source(rep.reference, rep.publisher, rep.origin)
                aid = self.reserve(sid, f"capture:{cap.sha256}#{rep.meta.get('pointer')}")
                self.finish(aid, "observed", [rep])
                self.done.add(("lookup", "advisory", rep.identifier))
            self._after_advisory(reps)
        self.trace.append({"round": self.round, "task": "lookup", "route": "ghsa-for-cve", "target": name, "status": status,
                           "observations": len(reps), "capture": cap.sha256 if cap else None,
                           "reason": "GitHub advisories that affect the package named in the question"})
        return status

    def keyword_search(self, query):
        key = ("search", "nvd-keyword", query)
        if key in self.done or not self.can_act(searches=True):
            return None
        self.done.add(key)
        holder = {}
        start = self.window.start.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")
        end = self.window.reference.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")

        def total(cap):
            n = cap.json().get("totalResults") if cap.status == "observed" else None
            return n if isinstance(n, int) and not isinstance(n, bool) and n >= 0 else 0

        def adapter(q, lim):
            cap = self.fetcher.get("services.nvd.nist.gov", "/rest/json/cves/2.0",
                                   [("keywordSearch", q), ("lastModStartDate", start), ("lastModEndDate", end),
                                    ("resultsPerPage", lim)])
            found = total(cap)
            if cap.status == "observed" and found == 0 and self.can_act():
                # Nothing about this product changed inside the window: take its newest records instead.
                # Still the same product, never a general feed.
                count = self.fetcher.get("services.nvd.nist.gov", "/rest/json/cves/2.0", [("keywordSearch", q), ("resultsPerPage", 1)])
                found = total(count)
                if found and self.can_act():
                    self.keyword_fallback = True
                    cap = self.fetcher.get("services.nvd.nist.gov", "/rest/json/cves/2.0",
                                           [("keywordSearch", q), ("resultsPerPage", lim), ("startIndex", max(0, found - lim))])
            self.matched = max(self.matched, found)
            reps = []
            if cap.status == "observed":
                for i, row in enumerate((cap.json().get("vulnerabilities") or [])[:lim]):
                    c = (row or {}).get("cve") or {}
                    if S.CVE.fullmatch(str(c.get("id", ""))):
                        reps.append(S.Representation(c["id"], "nvd", "nvd-api", f"https://nvd.nist.gov/vuln/detail/{c['id']}",
                                                     "NVD CVE API 2.0", S.nvd_time(c.get("lastModified")), S.nvd_fields(c),
                                                     cap.sha256, cap.url, published_at=S.nvd_time(c.get("published")),
                                                     meta={"timezone_basis": S.NVD_TZ_BASIS, "pointer": f"/vulnerabilities/{i}/cve"}))
            holder.update(cap=cap, reps=reps)
            return S.search_result(cap.status if reps or cap.status != "observed" else "no_result",
                                   [{"url": r.reference, "title": f"{r.identifier} (NVD record modified {r.version_at})"} for r in reps])

        body = discovery.search(self.ledger, adapter, provider="nvd-keyword", query=query, basis=["run"], limit=KEYWORD_RECORDS)
        cap = holder.get("cap")
        self.trace.append({"round": self.round, "task": "search", "provider": "nvd-keyword", "query": query, "basis": ["run"],
                           "search": body["search_id"], "status": body["status"], "hits": len(body["hits"]),
                           "capture": cap.sha256 if cap else None, "purpose": "keyword discovery"})
        urls = {h["url"] for h in body["hits"]}
        for rep in holder.get("reps") or []:
            if rep.reference not in urls or not self.can_act():
                continue
            cid = source_candidate_id(rep.reference)
            discovery.review(self.ledger, cid, status="shortlisted",
                             reason="NVD record that matches the product or package named in the question")
            sid = self._register(cid, "nvd", "NVD CVE API 2.0")
            aid = self.reserve(sid, f"capture:{cap.sha256}#{rep.meta['pointer']}")
            self.finish(aid, "observed", [rep])
            self.done.add(("lookup", "nvd", rep.identifier))
            self.track(rep.identifier, "keyword match in NVD")
            for t in self._cve_tasks(rep.identifier, set(self.scope["focus"]), priority=1):
                if not (t["kind"] == "lookup" and t["route"] == "nvd"):
                    self.pending.append(t)
        return body

    def _commit_until(self, when):
        cap = self.fetcher.get("api.github.com", f"/repos/{S.KEV_REPO}/commits",
                               [("path", S.KEV_JSON), ("until", when.strftime("%Y-%m-%dT%H:%M:%SZ")), ("per_page", 1)])
        if cap.status != "observed":
            return cap, None
        rows = cap.json()
        c = rows[0] if isinstance(rows, list) and rows and isinstance(rows[0], dict) else None
        if not c or not isinstance(c.get("sha"), str):
            return cap, None
        commit = c.get("commit") or {}
        return cap, {"sha": c["sha"], "date": S.iso((commit.get("committer") or {}).get("date")),
                     "message": (commit.get("message") or "").split("\n", 1)[0][:200]}

    def _kev_at(self, commit, cve):
        raw, doc = self.routes.kev_catalog(commit["sha"])
        if doc is None:
            return raw, None, False
        rec = next((v for v in doc["vulnerabilities"] if isinstance(v, dict) and v.get("cveID") == cve), None)
        return raw, rec, True

    def _kev_rep(self, cve, commit, raw, rec):
        return S.Representation(
            cve, "cisa-kev", "kev-git", f"https://github.com/{S.KEV_REPO}/blob/{commit['sha']}/{S.KEV_JSON}",
            "CISA KEV catalog (cisagov/kev-data mirror)", commit["date"], S.kev_fields(rec) if rec else {"listed": False},
            raw.sha256, raw.url, meta={"commit": commit["sha"], "commit_date": commit["date"],
                                       "commit_message": commit["message"], "path": S.KEV_JSON,
                                       "pointer": f"/vulnerabilities[cveID={cve}]"})

    def kev_entry(self, cve):
        """The KEV entry of one CVE: its current mirror version and, if it changed, the two versions that bracket
        the most recent change (bounded bisection over the mirror's commit history)."""
        key = ("kev-entry", cve)
        if key in self.done or "cisa-kev" not in self.cfg["allowed_categories"] or not self.can_act():
            return None
        self.done.add(key)
        sid = self.source(f"https://github.com/{S.KEV_REPO}/commits/main/{S.KEV_JSON}",
                          "CISA KEV catalog (cisagov/kev-data mirror)", "cisa-kev")
        aid = self.reserve(sid, f"kev-entry:{cve}")
        reps, cap_status, info = [], "error", {"identifier": cve}
        try:
            reps, cap_status, info = self._kev_versions(cve)
        except (ValueError, KeyError, TypeError, AttributeError):
            reps = []
        status, ids = self.finish(aid, cap_status, reps)
        self.kev_brackets[cve] = info
        self.trace.append({"round": self.round, "task": "kev", "route": "kev-entry", "target": cve, "attempt": aid,
                           "status": status, "observations": len(ids), "capture": reps[-1].capture_sha256 if reps else None,
                           "reason": "KEV entry of the identifier across mirror versions"})
        if info.get("listed") and info.get("latest"):
            self._kev_copies(cve, info["latest"])
        return status

    def _kev_versions(self, cve):
        info = {"identifier": cve, "listed": False}
        cap, head = self._commit_until(self.window.reference)
        if head is None:
            return [], (cap.status if cap.status != "observed" else "no_result"), info
        raw, rec, ok = self._kev_at(head, cve)
        if not ok:
            return [], raw.status, info
        if rec is None:
            return self._kev_removal(cve, head, raw, info)
        info.update(listed=True, latest=head)
        head_rep = self._kev_rep(cve, head, raw, rec)
        added = F.parse(rec.get("dateAdded")) if rec.get("dateAdded") else None
        first = None
        # Baselines, oldest first: shortly after the entry was added, else the start of the research window.
        baselines = ([added + timedelta(days=2), added + timedelta(days=10)] if added else []) + [self.window.start]
        for when in baselines:
            if not self.can_act():
                break
            _, c0 = self._commit_until(when)
            if c0 is None or c0["sha"] == head["sha"]:
                continue
            raw0, rec0, ok0 = self._kev_at(c0, cve)
            if ok0 and rec0 is not None:
                first = (c0, raw0, rec0)
                break
        if first is None:
            info["note"] = "no_earlier_mirror_version"
            self.negatives.append({"kind": "kev_history_not_available", "identifier": cve,
                                   "detail": "No earlier mirror version that lists this entry could be retrieved"})
            return [head_rep], "observed", info
        lo, lo_raw, lo_rec = first
        if lo_rec == rec or S.kev_whitespace_only(lo_rec, rec):
            info.update(note="unchanged_since_first_version", first_version_at=lo["date"])
            return [self._kev_rep(cve, lo, lo_raw, lo_rec), head_rep], "observed", info
        hi, hi_raw, hi_rec = head, raw, rec
        t_lo, t_hi = F.parse(lo["date"]), F.parse(hi["date"])
        steps = 0
        while t_hi - t_lo > timedelta(hours=1) and steps < MAX_BISECT and self.can_act():
            steps += 1
            mid = t_lo + (t_hi - t_lo) / 2
            _, c = self._commit_until(mid)
            if c is None:
                break
            if c["sha"] == lo["sha"]:
                t_lo = mid
                continue
            raw_c, rec_c, ok_c = self._kev_at(c, cve)
            if not ok_c:
                break
            if rec_c == rec:
                hi, hi_raw, hi_rec, t_hi = c, raw_c, rec_c, F.parse(c["date"])
            else:
                lo, lo_raw, lo_rec, t_lo = c, raw_c, rec_c, mid
        info.update(note="changed", adjacent=t_hi - t_lo <= timedelta(hours=1), bisect_steps=steps,
                    last_old_version_at=lo["date"], first_new_version_at=hi["date"], latest=hi)
        return [self._kev_rep(cve, lo, lo_raw, lo_rec), self._kev_rep(cve, hi, hi_raw, hi_rec)], "observed", info

    def _kev_removal(self, cve, head, raw, info):
        """The entry is not in the current catalogue. Walk back through the mirror versions of the research window:
        if an earlier version did list it, the pair around the removal is the finding."""
        asked = "status" in self.scope["focus"] or "cisa" in (self.scope.get("publishers") or [])
        depth = KEV_LOOKBACK_ASKED if asked else KEV_LOOKBACK
        newer, newer_raw, looked = head, raw, 1
        _, commits = self.routes._git_commits(S.KEV_REPO, S.KEV_JSON, self.window.start.isoformat())
        for commit in [c for c in commits if c["sha"] != head["sha"]][:depth]:
            if not self.can_act():
                break
            older_raw, older, ok = self._kev_at(commit, cve)
            if not ok:
                break
            looked += 1
            if older is not None:
                info.update(note="changed", adjacent=True, last_old_version_at=commit["date"], first_new_version_at=newer["date"])
                return [self._kev_rep(cve, commit, older_raw, older), self._kev_rep(cve, newer, newer_raw, None)], "observed", info
            newer, newer_raw = commit, older_raw
        info.update(note="not_listed", versions_checked=looked)
        return [self._kev_rep(cve, head, raw, None)], "observed", info

    def _kev_copies(self, cve, commit):
        for label, ref, pub, call in (
                ("csv", f"https://github.com/{S.KEV_REPO}/blob/{commit['sha']}/{S.KEV_CSV}", "CISA KEV catalog CSV (mirror)",
                 lambda: self.routes.kev_csv(commit["sha"], commit["date"], [cve])),
                ("feed", f"https://{S.KEV_FEED[0]}{S.KEV_FEED[1]}", "CISA KEV feed (cisa.gov)",
                 lambda: self.routes.kev_feed([cve]))):
            if not self.can_act():
                return
            sid = self.source(ref, pub, "cisa-kev")
            aid = self.reserve(sid, f"kev:{label}:{cve}")
            try:
                cap, reps = call()
            except (ValueError, KeyError, TypeError, AttributeError, UnicodeDecodeError):
                cap, reps = S.Capture("error", ref, self.clock().isoformat()), []
            status, ids = self.finish(aid, cap.status, reps)
            self.trace.append({"round": self.round, "task": "kev", "route": f"kev-{label}", "target": ref, "attempt": aid,
                               "status": status, "observations": len(ids), "capture": cap.sha256, "detail": cap.detail,
                               "reason": "copy of the KEV entry compared field by field"})


def run_question(scope, run_dir, *, hooks=None, transport=None, budgets=None, **kw):
    pipeline = QuestionPipeline(scope, run_dir, hooks=hooks, transport=transport, budgets=budgets, **kw)
    result = pipeline.run()
    return pipeline, result
