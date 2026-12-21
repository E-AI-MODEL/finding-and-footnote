# SIL Explorer research service

A bounded, question-driven research service on the unmodified NGBSE engine
(`E-AI-MODEL/NGBSE20.3`, pinned at `abe9474f46ad8dbd976ba674055d6fdd9c93deb5`, which was also the head of
`main` when this was built). Python 3.10+, standard library only.

## How the app runs it (no hosting)

The Lovable app does not call a hosted service. It runs this same package and the unmodified engine inside
the visitor's browser on Pyodide (CPython on WebAssembly): `src/lib/engine/engine.worker.ts` fetches the
engine files from GitHub at the pinned commit, checks each against a SHA-256 manifest, and calls
`sil_explorer/browser.py`, which runs `QuestionPipeline`, `build` and `validate` exactly like `worker.py`.
Differences from the hosted service: requests use the browser's network stack without credentials (GitHub
allows 60 requests per hour per visitor address, about two searches), `www.cisa.gov` is read through the
app's `/api/source` route because it blocks browsers, one search runs at a time, stopping ends the engine
(findings validated so far stay readable), and results are kept on the device for 72 hours.

The hosted service below remains available as an optional deployment and is what the tests exercise.

## Architecture

```text
Browser ──▶ Lovable app (TanStack Start server functions, zod-validated)
                 │  Authorization: Bearer <SIL_BACKEND_TOKEN>        (server side only)
                 ▼
        sil_explorer.service  (WSGI: validates, queues, reads validated files)
                 │  queue.sqlite            one private directory per run
                 ▼
        Supervisor ──▶ sil_explorer.worker  (own process per run, max 2 at once, killed after 330 s)
                 ▼
        QuestionPipeline(sil_pipeline.Pipeline)   ← upstream NGBSE: ledger, gaps, seeds, discovery,
                 │                                   lineage comparison, Blindspot review, sil_verify
                 ▼
        guarded transport (GET only, 7 allowlisted hosts) ──▶ ngbse.public_transport (pinned DNS/TLS, no redirects)
```

## Implementation inventory

| Upstream component | Use here |
| --- | --- |
| `ngbse/ledger.py`, `gaps.py`, `seeds.py`, `discovery.py`, `discovery_contract.py` | Unchanged. One append-only journal per run; every search is a native discovery event; follow-ups come from gaps and seeds |
| `ngbse/public_transport.py` (`api_request`) | Unchanged, behind an extra host allowlist |
| `ngbse/hosted.py` | Helpers reused: private storage, owner token, body limits, response headers. Its queue is single-run and bound to DataCite/Wikipedia and one host name, so the queue and routes here are new |
| `sil_pipeline.Pipeline` | Subclassed. Lookups, searches, issue reads, revision detection, lineage comparison, gatekeeper, review and outputs are upstream code |
| `sil_sources.Routes` / field extractors | Unchanged; reused for GitHub advisories and history, OSV, NVD and its change history, CVE Services, cvelistV5 history, KEV mirror/CSV/feed, EPSS, GitHub search and issues |
| `sil_verify.py`, `sil_readable.recompute` | Run on every finished run before a result is served |
| `sil-config.json` | Lineage edges and vocabulary reused; budgets tightened; dossier re-checks (`reproduction`) and the CNA sweep switched off |
| `ngbse/ballm.py`, `model_runtime.py` | Not used: no model is configured. Recorded in each run as `not_configured` |
| Exa / Firecrawl / web documents | Switched off (need keys; arbitrary web hosts are outside the allowlist) |
| `replay`, `recheck`, pilot runs, dossier builders | Historical experiment code; not used by a run |

Added here (missing upstream): question interpretation, round 1 from a question, three bounded routes
(KEV entry of one CVE across mirror versions by bisection, GitHub advisories by CVE, NVD keyword listing),
progress and cancellation hooks, the public finding, extra validators, queue/worker/API.

### Deviations from upstream, and why

- Round 1 starts from the interpreted question instead of a blind 30-day sweep. The sweep remains for
  questions without an identifier (KEV revisions, advisory-repository revisions).
- Old revisions are shown with their upstream freshness class instead of being dropped as stale: a user may
  ask about an old record.
- Values over 400 characters are stored in the journal as a digest (upstream rule). For display the original
  is re-derived from the captured bytes and accepted only if it reproduces that digest.
- `_linked_records` gets only `https://` references; upstream crashes on other schemes found in real records.
- The journal's `question` holds the interpreted scope, not the user's wording. The wording is never stored.

## Public API v1

All `/v1` routes need `Authorization: Bearer <token>`. JSON only, no query strings.

| Route | Purpose |
| --- | --- |
| `POST /v1/runs` `{"question": "…"}` | Start a run. `202 {"id","state":"queued"}`; `503 {"code":"busy"}` when the queue is full |
| `GET /v1/runs` | `{"runs": [...]}`: the status of every run inside the retention window, newest first |
| `GET /v1/runs/{id}` | Operational status: `state`, `phase`, `progress`, `partial_available`, `final_available`, `outcome`, `created_at` and the interpreted `scope` (identifiers, fields, keywords; never the question text) |
| `GET /v1/runs/{id}/result` | `{"available","final","finding"}`; the finding is validated, partial while running |
| `POST /v1/runs/{id}/cancel` | Stop; findings validated so far stay readable |
| `GET /v1/runs/{id}/evidence` | Evidence items referenced by the finding |
| `GET /v1/history` | Dossier 4.1, verified against its manifest, marked historical |
| `GET /v1/health` | Liveness and pinned commit |
| `GET /healthz` | The only route without a key: `{"ok": true}` for a host's liveness probe |

The finding schema is `FINDING` in `sil_explorer/validate.py` (exact keys, bounded sizes) and is mirrored with
zod in `src/lib/sil.schema.ts`. `outcome` is one of `completed`, `partial`, `no_sources`, `no_difference`,
`insufficient_evidence`, `source_unavailable`, `rate_limited`, `timeout`, `cancelled` (`in_progress` for partial
results; `backend_error` only in the status). Raw journal records, prompts, notes and credentials are never served.

## Validation before anything is served

1. Strict schema.
2. The journal's hash chain replays; upstream `sil_verify` passes (captures match their SHA-256, journal head
   matches the result, the report re-renders byte for byte).
3. Every evidence reference is an observation in the journal with the same value and version, and its captured
   bytes exist and hash correctly.
4. Every shown value equals its evidence; equal/different is recomputed; a revision needs two dated versions of
   one record in the right order and is recomputed from the two captured files with upstream `recompute`.
5. An arrow needs a lineage edge with a documentation link from `sil-config.json`, or two versions of one record.
   Everything else must be the non-directional "Records vergeleken".
6. An issue's text is re-read from its capture to confirm which date it shows.

Comparisons that fail are removed and counted in the finding. `sil_verify` itself only checks points 2 and the
revision recomputation; points 3–6 are added here.

## Limits and safety

Per run: 3 rounds, 70 ledger actions, 10 searches, 110 requests, 270 s, no model calls. 2 concurrent runs,
4 queued, 30 kept, removed after 72 h, 1 GiB storage. GET only to: api.github.com, raw.githubusercontent.com,
api.osv.dev, services.nvd.nist.gov, cveawg.mitre.org, api.first.org, www.cisa.gov. Source content is data:
it cannot change hosts, budgets or scope. No scanning, no exploitation, no contact with vulnerable systems.

## Install and run

```sh
sh scripts/fetch_ngbse.sh                 # clones the pinned commit to ~/.sil-explorer/NGBSE20.3
python -m sil_explorer init               # private storage and an access key in the data directory
python -m sil_explorer serve              # 127.0.0.1:8787
python -m unittest discover -s tests      # fixture-based tests, no network
```

Docker (any host that runs containers and offers HTTPS):

```sh
docker build -t sil-explorer backend/
docker run -p 8787:8787 -v sil-data:/home/sil/data \
  -e SIL_EXPLORER_TOKEN=<32-128 characters> -e GITHUB_TOKEN=<optional> sil-explorer
```

Step-by-step hosting (Render blueprint, or any Docker host): see `DEPLOY.md`.

Put the service behind HTTPS. Then set two secrets in the Lovable project: `SIL_BACKEND_URL` (the https
address) and `SIL_BACKEND_TOKEN` (the same value as `SIL_EXPLORER_TOKEN`).

Environment: `NGBSE_ROOT`, `SIL_EXPLORER_DATA`, `SIL_EXPLORER_TOKEN`, `SIL_EXPLORER_HOST`, `PORT`,
`GITHUB_TOKEN` (optional; without it GitHub allows 60 requests per hour per address, enough for about three runs).

## Known limitations

- Questions are interpreted with fixed rules (identifiers, field words, keywords), not a language model.
  A question without a CVE or GHSA identifier is answered from recent revisions in the window, not from the
  question's exact subject.
- "Getroffen versies" across publishers are placed side by side; ranges are not interpreted as equal or different.
- KEV history is limited to what the `cisagov/kev-data` mirror holds; the change time is bracketed by two
  mirror versions, found with at most 9 bisection steps.
- Vendor advisory pages, distribution trackers and scanner databases have no adapter yet.
- The review is a self-review by the same pipeline (upstream limitation).
- The Docker image and a hosted deployment were not built or run in the build environment.
