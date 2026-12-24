# Which NGBSE techniques really run in SIL Explorer

Audit of 24 December 2026. App at `4bb0c6e`, engine NGBSE20.3 at `bfc7a2e`. The app was not changed for it.

**Conclusion.** The owner's hypothesis holds for one important part. The app runs the engine, but switches off the step that lets questions travel from one run to the next. In a trial with equal sources and budgets, that step alone made the difference in Discovery. It made none for a single CVE or product. No new technique is needed for this.

"Runs" below means: seen in the journal or counted by the interpreter in the 18 runs of [trial 1](../experiments/capability-trial/run-1/calls.json). It does not mean: present in the code.

## Matrix

Files without a path are in `experiments/sil-reproduction/sil_pipeline.py` of NGBSE20.3 (E) or `backend/sil_explorer/` (A).

| Technique, and what it is for | Origin | In the app | Runs? | Contribution seen |
|---|---|---|---|---|
| **Evidence ledger**: append-only evidence | PR #1, `ngbse/ledger.py`, `test_ledger.py` | Used unchanged, replayed by A `validate.py` | Yes, 18 of 18 | Every value traces to a capture |
| **Gap detection** | PR #2, `ngbse/gaps.py`, `test_gaps.py` | Unchanged | Yes, 18 of 18 | 46 gaps in a 72-hour Discovery |
| **Comparing versions over time** | PR #19, E `detect_revisions`, `compare` | Used; A removes double file versions | Yes | Most findings |
| **Follow-up from a gap, within a run** | PR #19, E `derive_tasks`, `_tasks_for` | Unchanged | Yes, in part | 9 of 46 gaps got a step. Most others are "review question": the engine knows no step for them |
| **Weightless seeds that travel** | PR #19 (`_carry_in`, `carry_out`), counted in #28, `test_sil_followup.py` | **Switched off**: `previous=None` in A `pipeline.py`; A `browser.py` deletes journal and `carry.json` after each run | **No.** `carry_out` writes a file that is then deleted | None. With it: 5 answer candidates against 0 |
| **A seed asks its own question** | PR #29 (on `main` through `56a1387`, `484a8f0`), E `follow_up_steps`, `carry_reassess` | Same | **No**, there is never a seed | As above |
| **Possible origin of a change** | PR #29, E `explain` | Used; A `ask_origin` puts the question in the same run, for at most 2 advisories | Yes | Origins found for single CVEs |
| **CNA route**: changes at one CVE issuer | PR #24, E `cna_changes` | **Switched off**: `cna_sources=[]` | **No** | One followed fact over 30 days, none over 72 hours |
| **KEV history and copies** | PR #24, E `kev_history`, `kev_copies` | Used and extended | Yes | Deadlines, removals |
| **Repeat detection** between runs | PR #24, `reported_before` | Falls away with the carry. A looks up earlier nuggets on the device, for display | No | None |
| **Blindspot review** | PR #19, `sil_review.py` | Unchanged | Yes | Counter-checks and alternatives. It is a self-review |
| **BALLM**: a model proposes, never decides | PR #1, #6, `ngbse/ballm.py`, `test_seeds.py` | Replaced by "not configured" (A `ballm`) | **No**, 0 calls | None. In the NGBSE runs it did not run either: no key |
| **Productive Gaps** | PR #5, content on `main` through #9, `ngbse/productive.py` | Not loaded | **No** | Not a loss: E `_tasks_for` does this job for security records |
| **Open Discovery**: unknown public sources | PR #3, through #9, `ngbse/explore.py` | Not loaded; fixed list of hosts | **No** | Deliberate: a visitor's browser may not open arbitrary addresses. The price is that an unknown publisher is never found |
| **Structure & Temporal Engine** | PR #4, through #9, `ngbse/structured.py` | Not loaded | **No** | Made for datasets, not needed for CVE records |
| **Web documents, Exa, Firecrawl** | PR #19 | Removed from the allowed categories | **No** | Need a key or open hosts |
| **Archived pages** | PR #26, `ngbse/archive.py` | Host not allowed | **No** | None |
| **OSINT metadata, PubMed** | PR #25, #27 | Not connected; the CSAF cases are empty in the engine's own configuration too | **No** | PubMed has no place in this app |
| **Notes arm** (control) | PR #16, #19 | Not offered | **No** | Belongs to experiments |
| **Shadowseed, Shadowseed Pro** | Own repositories, frozen archive | Not code but principles: weight 0, expiry, negative results | Principles yes; expiry no, because nothing travels | Expiry ran in the trial: 9 seeds |
| **Gaps in the research model itself** | `CHAIN-DISCOVERY.md`, E `model_challenges` | Runs, shown only as a claim question | Yes, hardly | See below |
| **Agent Trace** | App PR #7, #16, #17 | Own route | Separate path | Reads public marks of agents, not their behaviour. Its output does not feed Discovery |

## Where a question gets lost

1. A run ends with open questions. The 72-hour Discovery of run 2 left 39 that could travel.
2. The app shows them under "Open questions" and keeps them on the device.
3. "Trace this record" then opens a search for the **bare record number** (`src/routes/inquiry.tsx`). The field, the two versions and what was missing are gone. This is the fault that `WEIGHTLESS.md` describes and that NGBSE repaired.
4. A next Discovery starts empty.

The choice was in the first commit of the engine layer (`cbadfa5`, 21 December), for separate questions of separate visitors. It was not reconsidered when Discovery and saved results arrived.

## Independent support from an existing run

NGBSE's own run 51599938033 followed 9 changes in affected versions. Its journal names the step that found each one: **6 came from travelled seeds, 3 from the CNA route, 0 from anything the app has on.** All three changes that stopped inside NVD came from seeds of three days earlier. In the live Discovery of the app on the same day, no changed fact was followed.

## Can it find gaps in its own model?

Barely. `model_challenges` holds three fixed sentences: a revision is no loss, a withdrawal has no place in the function list, and a copied score is not its origin. It repeats what its maker already saw. It cannot find a party, step or form of loss that nobody thought of. The means the engine has for that are BALLM, unknown sources and a person who judges. The first two are off. This is a real shortage of technique in use, not only of integration.

## Faults found

1. **Our own pull request counted as "someone who already knows".** Repaired in #19.
2. **One bulk commit is read as hundreds of changes.** A carried question about `CVEProject/cvelistV5` recorded 1,771 observations and took 64 minutes, partly because the trial counted every function call. The engine's `publisher_repos` lacks that repository. It must be added before seeds may travel in a browser.
3. **A full Discovery does not reach the counter-check of golden nuggets.** With the old seeds the run had used all its 100 actions, so the last condition could not be met. Seen in both Discovery arms that had a break. Room must be kept free for it.
4. **A nugget rule may be too wide.** For CVE-2026-138442 the app names a golden nugget because CISA added its own KEV link to the CVE record before GitHub showed it. That looks like routine. The owner should judge it.

## Advice

In this order, each with its own tests:

1. Let questions travel between Discovery runs on the same device: keep `carry.json` with its journal in the browser and hand both to the engine's own `_carry_in`. Add the publisher of fault 2. Keep an action free for fault 3.
2. Let "Trace this record" keep the question instead of only the number.
3. Leave the CNA route off for 72 hours. Consider it for 30 days.
4. Do not connect Productive Gaps, the Structure engine, PubMed or the archive: no gain is shown.
5. Decide separately about BALLM. It needs a model and costs money. Without it, or a person, the model does not question itself.

## Limits of this audit

- The build and test history was read through commits, pull request titles, documents and the code at the pin. Not every line of all 29 pull requests was read.
- The live app was checked with two runs on 24 December (Discovery and CVE-2025-39965). The trial ran in CPython, not in a browser.
- Shadowseed, Shadowseed Pro and Shadow Seed Study were read at the level of their README files and file lists.
- The auditor also wrote parts of the app and the seed rule. This is a self-review.
