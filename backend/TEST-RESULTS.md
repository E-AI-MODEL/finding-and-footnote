# Test results (21 December 2026, build sandbox)

Reported separately, as required: upstream regression, fixture-based, live-source, browser.

## 1. Upstream NGBSE regression (pinned commit abe9474f, unmodified checkout)

`python -m unittest discover -s tests` → **347 tests, OK, 1 skipped** (the PDF check needs pypdf, not installed).
The listed subset (`test_sil_dossier_v4`, `test_sil_pipeline`, `test_sil_register`, `test_sil_chain_reproduction`,
`test_sil_kev_reproduction`, `test_research`, `test_discovery`, `test_orchestrator`, `test_ledger`,
`test_public_sources`, `test_hosted`) → **170 tests, OK, 1 skipped**. No upstream test was changed.
Dossier 4.1 PDF and JSON match their manifest (SHA-256 checked; also on every `/v1/history` load).

## 2. Fixture-based (`backend/tests`, invented data, no network)

`python -m unittest discover -s tests` → **30 tests, OK**. Covered: equal values kept as results; a downstream
difference without loss or cause wording; reversed version order; missing timestamp; missing sources;
shared-origin caveat; unrelated records; ambiguous scope; unsupported direction; invalid evidence reference;
altered capture; timeout; rate limit (all sources and one source); cancellation; instructions embedded in an
issue; allowlist refusals (metadata address, localhost, POST); two runs in parallel; strict schema; no internal
state in the finding; access key; bounded queue; question text not stored; dossier cases SIL-001, SIL-004,
SIL-006, TRACE-001 keep their classification and limits.

## 3. Live-source runs (real public APIs, through the service API)

None of these identifiers or findings is in dossier 4.1.

| Question | Outcome | What was established |
| --- | --- | --- |
| Ransomware flag / deadline of CVE-2026-72898 in KEV and NVD | partial (2 follow-up searches refused by GitHub) | KEV mirror changed `knownRansomwareCampaignUse` Unknown → Known (bracketed by bisection, recomputed from both captured catalog versions); deadline and date added equal in mirror, CSV, cisa.gov and NVD |
| Severity of GHSA-jfh8-c2jp-5v3q in GitHub, OSV, NVD | partial (same reason) | Advisory repository revised the CVSS vector (added E:H); severity, CWE and vector equal across API, repository and OSV |
| "Kwam de aangepaste deadline ook in andere publicaties terecht?" (no identifier), browser at 390 px | completed | Two entries (CVE-2026-80325, CVE-2026-80326) removed from the KEV mirror between 17 and 18 December 2026 |
| Affected versions of CVE-2021-44228 in NVD and GitHub | partial | Four descriptions placed side by side; shared version numbers listed; not equated |
| Same no-identifier question, cancelled after 3 requests | cancelled | Stopped at 9 requests; validated partial finding stayed readable |

The first two ran concurrently with the third queued (limit of 2). Every final finding passed upstream
`sil_verify` and the added validators with 0 comparisons removed. One run made during a GitHub rate limit
(60 requests per hour without a token) returned a correct, smaller "partial" result.

## 4. Browser (Playwright, dev server → server functions → service)

1280 px and 390 px: question → real progress states → validated partial result while running → final result →
"Bekijk bewijs". No horizontal overflow, no console errors. Server-function responses and page HTML contained
no backend address, access key, journal identifiers or prompts. History page: 15 entries, filters work.

### Interface revision (21 December 2026, 393 px and 1280 px, live service)

Fixture tests: 31 OK (added: run list is newest first and holds no question text). Frontend tests: 9 OK.
Browser, against the live service: example fills the field and the identifier is recognised; the run list
opens a finished run; the answer is copied to the clipboard; the text report downloads; the switch shows the
remaining comparisons; "Bewijs" on a value opens that evidence item; evidence search; a real run on
GHSA-jfh8-c2jp-5v3q was not stopped by a tap and was stopped by holding the button, and its validated partial
result stayed readable; history filters and cards. No horizontal overflow, no console errors.
Not checked: the share sheet on a real phone (the report was delivered as a download in the test browser).

## Not verified

- The Docker image was not built; no hosted deployment exists yet.
- The published app (Cloudflare runtime) calling a hosted service over HTTPS.
- Screen-reader behaviour with a real screen reader (structure and live regions were checked in the accessibility tree only).
- Runs with a `GITHUB_TOKEN`.

### Wording revision (21 December 2026)

All interface texts and the sentences the service writes into a result were rewritten in plain Dutch; no rule
or comparison changed. Fixture tests: 31 OK. Frontend tests: 9 OK. Browser at 393 px against the live service:
a real run on the no-identifier deadline example finished and showed the new wording on the question, progress,
result, results list and archive screens. Publisher names (such as "CISA KEV (mirror cisagov/kev-data)") and
the English dossier texts were left as they are.

## Addendum, 21 December 2026: engine running in the browser

The app now runs the same engine in the visitor's browser (see `README.md`, "How the app runs it").

- Fixture-based: `python -m unittest discover -s backend/tests` → **36 tests, OK**. New: the in-browser entry
  (`browser.py`) gives the same outcome, answer, comparisons and links as the hosted path on the same invented
  world; it refuses other hosts, other methods and followed redirects; it never sends a credential; rate limits
  and unreachable sources are reported as such.
- Live, in a real browser (Chromium, 393 px): "CVE-2023-20867 deadline" finished with 25 comparisons using
  27 GitHub requests; holding the stop button ended a running search; the archive (dossier 4.1) passed its
  manifest check in the browser.
- Upstream `main` is still at the pinned commit `abe9474f` (checked with `git ls-remote`).

Not verified: a real iPhone, the published build in a browser, behaviour after GitHub's 60-requests-per-hour
limit is reached in the browser. Differences from the hosted service are listed in `README.md`.
