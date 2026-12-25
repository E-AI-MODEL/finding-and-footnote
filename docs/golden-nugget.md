# Golden nugget

Definition by the owner of Project SIL, 24 December 2026. The text up to "How the app applies it" is his; change it only on his word.

A golden nugget is an unexpected, evidence-backed discovery that emerges from investigating the security information chain, exposes, clarifies or resolves a meaningful gap in our understanding, and adds knowledge beyond what the individual sources reveal in isolation.

The discovery may concern any part of the chain: the original source, subsequent representations, the parties that distribute and process the information, the agents that interpret it, or the eventual recipient. It may reveal information loss, an overlooked relationship, a discrepancy, a previously unnoticed dependency or an explanation that challenges an existing assumption.

## Research distinction

- **Signal:** an observation that attracts attention.
- **Gap:** missing or insufficient knowledge that warrants investigation.
- **Blindspot:** a gap or relevant perspective that has escaped attention within the observed research or information process.
- **Seed:** a testable research question retained without assuming its answer.
- **Golden nugget:** the substantive, evidence-backed discovery arising from that investigation, or an unexpected discovery that exposes a new gap.

A golden nugget must be traceable to sources and observations, have demonstrable significance for understanding the chain, and withstand relevant counterchecks. Neither an isolated search hit nor a model-generated hypothesis is sufficient. Proven harmful information loss or downstream impact is a separate evidential claim, not a prerequisite.

**Reference case:** CISA revised a KEV deadline. Comparison with downstream alerts revealed that the earlier deadline remained visible elsewhere in the chain. The nugget was the evidenced disparity between representations, not the CVE, the revised deadline on its own, or an assumed consequence for security teams.

This is the operational meaning of Gap as a Feature: the gap opens a direction for inquiry; the nugget is what we genuinely learn by following it.

## Place in the pipeline

Also the owner's, the same day: nuggets are the unique findings of the pipeline as a whole (NGBSE, Blindspot and the rest). Everything the pipeline finds stays visible; a nugget is what clearly stands out above that. Nobody goes looking for nuggets, because that is not how NGBSE works.

So the research follows gaps without knowing what they lead to. Judging comes afterwards and starts no lookup of its own, except the counter-check whether others already know it.

## Open points in the definition

Proposed by the assistant when checking the definition against the NGBSE canon; not yet decided by the owner.

1. **Unexpected compared with what?** Answered by the owner: compared with the chain. See below.
2. **Who decides?** The canon keeps proposer, gatekeeper and evaluator apart. The app proposes and checks; its review is a self-review. Used now: the app calls it a nugget by fixed conditions and says that the review is not independent.
3. **How long is it one?** A nugget can become known, be repaired or be refuted. Used now: it holds for the date of the run.

## The chain is the yardstick

From the analytical framework of dossier 3 (`experiments/sil-reproduction/Security-Information-Loss-evidence-v3.0 2.json` in NGBSE20.3). The unit is one fact or instruction with a source version, followed over the 17 functions and the hand-overs between them. `backend/sil_explorer/chain.py` lays out every station the run saw for each fact that changed.

| State of a station | Meaning |
|---|---|
| Changed | The change itself, with its date |
| Followed | Shows the new value |
| Stopped | Still shows the former value after its usual refresh time |
| Another value | Shows neither the former nor the new value |
| Waiting | Not yet, within the usual refresh time |
| Not comparable | Read, but the values cannot be compared without guessing |
| Not seen | Not read in this run: a gap, not a sign of anything |

Read from the stations: propagation, persistence, amplification, accumulation, recovery, and a value that went back to what it was. **Loss** is a separate claim and is not named.

One publisher can be two stations. NVD takes in the CVE record (N09) and keeps its own product list (N07). On 24 December a comparison of two records said that NVD left a change out; the chain showed that NVD had taken it in and that its own list had not followed.

## What stands out

`backend/sil_explorer/gold.py` looks at the finished chains. Four things can stand out, because no station shows them by itself:

- **A break:** the change reached one step and stopped before another.
- **A return:** a value went back to what it was before.
- **A party:** someone nobody names stands at the start of the chain.
  Order in time is no cause, so two ordinary explanations are tested first: GitHub has not reviewed the advisory (a program then fills it from NVD), or a third source had the same reference earlier.
- **An omission:** a step leaves out what the steps around it name, without any change.

The conditions stand at the top of that file. Every chain stays in the report, also without a nugget, with the condition it misses. A nugget that an earlier result on the same device already held says so.

Something can also be missing without any change: a step leaves out what the steps around it name. That is a row of the chain too (`silent-gaps.md`), judged by the same conditions; instead of a change it needs a gap that the engine recorded.

## What the app does not see yet

- **N10 to N17.** Matching, decisions, action and verification are not public. The app says so under every chain.
- **N01 to N04, and N14.** Discovery, reporting, validation, the fix and its delivery are not followed.
- **More copies.** Affected versions at GitHub, OSV.dev and Linux distributions are read, but not placed in the chain.
- **An explanation in free text,** such as a reason in a pull request. The app names the pull request and leaves the reading to a person.
