# SIL Explorer (Finding and Footnote)

SIL Explorer checks what public security records actually say, how their versions changed, and whether a recorded difference travels along a documented dependency. A difference, a revision, and an observed security outcome are distinct things.

Live app: https://finding-and-footnote.lovable.app

Lovable project: https://lovable.dev/projects/f70358c8-347c-416e-bfac-3b84b36782fe

## Architecture

The browser runs the original Python NGBSE20.3 engine through Pyodide. The pinned engine files are verified against `src/lib/engine/manifest.ts`; the Explorer integration layer validates the journal, captures and comparisons before sending a finding to the TypeScript UI. The UI renders, checks and exports the finding. An optional hosted Python service is provided in `backend/`.

The engine commit remains `bfc7a2e143d97da1e0447cfd7c7be091e4584be5`. Pyodide remains 314.0.8. The historical dossier never substitutes for live research.

## Development

```sh
git clone https://github.com/E-AI-MODEL/finding-and-footnote.git
cd finding-and-footnote
npm ci
npm run dev
npm test
npm run lint
npx tsc --noEmit
npm run build
```

For the Python tests, check out NGBSE20.3 at the exact pinned commit in a separate directory and set `NGBSE_ROOT` to that directory.

```sh
NGBSE_ROOT=/path/to/NGBSE20.3 PYTHONPATH=backend python -m unittest discover -s backend/tests
NGBSE_ROOT=/path/to/NGBSE20.3 PYTHONPATH=backend python backend/scripts/make_fixtures.py
```

## Audit and limits

See [the JSON report contract](docs/report-json.md), [implementation plan](docs/sil-audit-plan.md) and [security policy](SECURITY.md). New publisher routes are bounded and exact-match only. A failed request, a missing match, an undated record or a budget stop is not proof of missing information. A complete audit means no validated comparison was omitted, not that every possible source was checked. Source authenticity and operational consequences are not independently verified.

## Lovable sync

Changes merged into the GitHub default branch sync back into the linked Lovable project. Review the PR and CI before merging; do not make competing edits in Lovable during the merge.

### Investigate and Inquiry

Investigate starts research from a question; Inquiry starts a bounded native discovery run over recent public changes and exposes the unresolved gap/seed/Blindspot questions. Both use the same pinned engine and verifier. Inquiry keeps an on-device review log including negative outcomes and deferred candidates. No scheduled scanning, automatic exploitation claims or popularity ranking. See `docs/sil-audit-plan.md`.
