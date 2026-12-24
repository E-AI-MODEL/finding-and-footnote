# Trial: the app as it is, against the app with the existing NGBSE techniques connected

Fixed on 24 December 2026, before any run. Changes after the first run are listed under "Deviations" in `RESULT.md`.

## Question

Does connecting techniques that already exist in NGBSE20.3 (pin `bfc7a2e`), but that the app switches off, let a second run investigate more open questions and find more, at the same budget?

## Arms

Every arm uses the same engine, the same question, the same frozen reference time, the same budgets of the app and the same hosts.

| Arm | What it is |
|---|---|
| start | A first run of the app as it is. Both arms follow it. |
| A | A second run of the app as it is. It starts empty, because the browser deletes the journal and `carry.json` after a run. |
| B | A second run that gets the journal of `start` through the engine's own `_carry_in`, and the engine's own `cna_sources`. |
| B-carry, B-cna | Discovery only: each of the two by itself, to see which one causes a difference. |
| B-old | Discovery only, exploratory: carries from NGBSE pilot `20261221T040143Z`, three days old, instead of from `start`. |

Not connected in any arm, and reported as not run: BALLM (no model key), Exa and Firecrawl (no key), web documents and the archive (hosts outside the allowlist of the app), dossier re-checks (the app must never read them in a research run).

## Questions

1. Discovery, 72 hours.
2. `CVE-2026-138442`: the first exploited vulnerability in the live Discovery of 24 December.
3. `CVE-2026-82802`: the first open question that same result advised.
4. `CVE-2025-39965`: a known case, used while the chain was built. A control, not a test.
5. `lodash`: the acceptance case of the app since its audit.

## What is counted, from the verified journal and the validated finding

1. **Questions investigated:** gaps for which a follow-up step came back with an answer or with "nothing found". Carried ones are counted apart.
2. **Answer candidates:** dated changes upstream that hold the same value (`explain`), and followed facts of which at least one later station could be judged.
3. **Hypotheses rejected:** followed facts that were ruled out by evidence (ordinary route, own choice after the change, a documented reason, known to others), and seeds that were dismissed.
4. **Findings with sufficient evidence:** validated differences and changes, without equal values and without changes to links or spacing only.
5. **Cost:** requests, seconds, refused requests, and findings of A that B misses.

Counts of sources, gaps or seeds are no measure of success.

## Decision rule

- B is **better on a question** only if it has an answer candidate or a finding that A lacks **and** misses no finding of A.
- If B gains one and misses another, the outcome is **mixed**. If neither differs, there is **no difference**.
- A technique is advised for the app only if its own arm shows the gain. Without a gain it stays off, and that is recorded.

## Known limits

- The second run follows within minutes. This shows whether the mechanism works, not whether seeds pay off over days. That is the [longitudinal experiment](https://github.com/E-AI-MODEL/NGBSE20.3/blob/main/docs/EXPERIMENT-LONGITUDINAL.md), and this is not it. There is no notes arm.
- Sources can change or refuse between two arms. The order of A and B alternates per question.
- It runs in CPython on GitHub Actions with a read-only token, not in a browser.
- The maker of the app chose the measures. Nobody else judged whether a finding matters.

## Amendment before run 2 (24 December 2026)

Run 1 ([51620253603](https://github.com/E-AI-MODEL/finding-and-footnote/actions/runs/51620253603), result in `run-1/result.json`) could not decide the question. GitHub refused many requests after the first run, so that `start` and A differed as much as A and B, although they are the same configuration. Its outcomes are kept and are not used as an effect. Fixed before run 2:

1. **Same answers for every arm.** A source answer is fetched once and given to every later arm that asks for exactly the same. A refused request is repeated after a wait and is never shared.
2. **No limit on time, in any arm.** A shared answer is faster, which would favour the later arm. Requests, actions, searches and rounds keep the limits of the app; a shared answer counts as a request.
3. **`CVEProject/cvelistV5` counts as a publisher, in every arm.** In run 1 a carried question about that repository read one bulk commit as 694 changes and took 64 minutes.
4. **One question is added:** Discovery over 30 days, the widest choice the app offers, because the engine's own runs use 30 days. B-old runs for both Discovery questions.
5. **Stricter:** an answer candidate of A that B misses now also counts as missed.
6. The interpreter no longer counts function calls, because that slowed run 1; its counts stand in `run-1/calls.json`.
