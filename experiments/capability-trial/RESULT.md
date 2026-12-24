# Result of the trial, 24 December 2026

Rules: [PROTOCOL.md](PROTOCOL.md). Run 2: [51638472074](https://github.com/E-AI-MODEL/finding-and-footnote/actions/runs/51638472074), commit `8658a2d`, reference 17:53:41 UTC, tarball SHA-256 `5158a6cfdf28ec80ac1252a02793f9c67fc8fb47e05620229b4bdf5dd431cbbc`. Every journal replays and equals the head in `run-2/result.json`. The journals are in the log and the artifact of the run (90 days), not in this repository.

`start` and A are the same configuration and gave the same counts on all six questions, so the difference below is not chance in the answers of the sources.

## Outcome by the rule fixed beforehand

| Question | B: both connected | Carry only | CNA route only | Carry from a run of three days old |
|---|---|---|---|---|
| Discovery, 72 hours | **better** | **better** | no difference | mixed |
| Discovery, 30 days | mixed | mixed | mixed | mixed |
| CVE-2026-138442 | no difference | | | |
| CVE-2026-82802 | no difference | | | |
| CVE-2025-39965 (control) | no difference | | | |
| lodash | no difference | | | |

## What was counted

| | Requests | Questions investigated | of these carried | Answer candidates | Findings | Missed from A |
|---|---:|---:|---:|---:|---:|---:|
| 72 hours, A | 133 | 9 | 0 | 0 | 4 | |
| 72 hours, B | 124 | 37 | 10 | 5 | 7 | 0 |
| 72 hours, carry of three days old | 145 | 40 | 19 | 18 | 12 | 2 |
| 30 days, A | 158 | 20 | 0 | 0 | 10 | |
| 30 days, B | 164 | 32 | 15 | 6 | 14 | 3 |
| 30 days, CNA route only | 147 | 18 | 0 | 1 | 10 | 3 |
| 30 days, carry of three days old | 165 | 40 | 19 | 18 | 16 | 4 |
| lodash, A | 78 | 7 | 0 | 4 | 15 | |
| lodash, B | 73 | 17 | 9 | 4 | 15 | 0 |

Two notes on this table. An answer candidate can appear twice: as a dated origin and as a followed fact. And the three findings that B misses over 30 days are version lists set side by side that the app itself marks "not directly comparable".

## What it shows

- **In Discovery, seeds that travel find what the app does not.** Without them no changed fact was followed at all. With the three-day-old seeds the run followed 7 changes in affected versions, among them all three where the change reached NVD's copy and stopped before NVD's product list. It also found 11 dated possible origins.
- **For one CVE or product they add nothing yet.** More questions were put (lodash 17 against 7), and none gave a new finding. A trace already asks these questions itself.
- **The CNA route did nothing over 72 hours** and found one followed fact over 30 days.
- **Rejected or empty, kept as such:** four carried steps over 72 hours and five over 30 days came back with nothing. One possible origin was ruled out as the ordinary route. Nine old seeds expired in B-old.
- **It costs something.** The budget is shared, so follow-up of old questions pushes out some new comparisons.

## What it does not show

- The 11 origins and 7 version changes are mostly one event: Linux and Red Hat records updated around 19 December. They are not 18 independent discoveries.
- B-old is exploratory. Its seeds come from NGBSE's own run of 21 December, which had a larger budget than the app.
- No arm produced a golden nugget in Discovery. For the three breaks the question "does anyone know?" was never put, because the run had already used its 100 actions.
- There is no notes arm and nobody else judged the findings. It says nothing about seeds in general.

## Run 1

Undecided. The engine probably did not recognise the form of the job's token, so requests were not signed in. GitHub refused many of them after the first run, so equal configurations differed. By its own rule it said "better" for Discovery 72 hours and CVE-2026-82802, "worse" for CVE-2025-39965 and "no difference" for the other two. In run 2 the last two CVE outcomes disappeared. Run 1 also showed a fault: see "Faults found" in the [audit](../../docs/ngbse-capability-audit.md).

## Deviations

None after the amendment.
