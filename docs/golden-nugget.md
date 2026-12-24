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

1. **Unexpected compared with what?** Answered by the owner on 24 December: compared with the chain. The yardstick is the analytical framework of dossier 3 (`experiments/sil-reproduction/Security-Information-Loss-evidence-v3.0 2.json` in NGBSE20.3): one fact or instruction, followed over the 17 functions and the hand-overs between them, with six things that can happen to it: loss, propagation, amplification, accumulation, persistence and recovery. **Not built yet.** The app still compares two records at a time.
2. **Who decides?** The canon keeps proposer, gatekeeper and evaluator apart. The app proposes and checks; its review is a self-review. Used now: the app calls it a nugget by fixed conditions and says that the review is not independent.
3. **How long is it one?** A nugget can become known, be repaired or be refuted. Used now: it holds for the date of the run.

## How the app applies it

`backend/sil_explorer/gold.py` judges what the run found. It can recognise five shapes. The conditions stand at the top of that file.

| Shape | What it shows | Part of the definition |
|---|---|---|
| `issue_left_behind` | A public alert still shows only the former KEV deadline | Reference case |
| `copy_left_behind` | A documented copy still holds another value after its refresh time | Discrepancy |
| `removal_left_behind` | NVD still shows a KEV listing that CISA withdrew | Discrepancy |
| `versions_left_behind` | NVD calls a version differently than the CVE record, after taking in the change | Discrepancy |
| `other_party` | A reference in an advisory was put in the CVE record first by a party that is not its maker | Overlooked relationship |

## What it does not recognise yet

- Agents that interpret the information, and the eventual recipient. A changed page of an AI product is a signal. What an agent or a person made of it is not observed.
- An explanation found in free text, such as a reason in a pull request. The app names the pull request and leaves the reading to a person.
- A discovery that fits none of the five shapes. The open questions are the place to look for those; a person can promote one, the app does not.
