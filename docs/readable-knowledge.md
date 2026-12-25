# From recorded values to a readable account

`backend/sil_explorer/story.py` tells what a run found out, in fixed sentences filled with recorded values. No model takes part.

| Part | Where it comes from |
|---|---|
| What a list of versions says | `sil_meaning.py` in NGBSE, by the rules of the CVE Record Format: a version that is not listed has the default status, and a missing default means unknown |
| Each step | One dated version of the record, only when it says something else than the one before |
| In other sources | The newest value that this run read there |
| Still open | A question with a way to look into it |

What it does not do: name a loss, a cause, an effect or an urgency. The order of stories says what kind of statement changed, not how bad it is. A story is not a golden nugget; those keep their own conditions.

## Levels that stay apart

Observation (evidence), established difference (comparison or story step), open gap (question), hypothesis with other explanations (review), followed relation (chain). Information loss and effect are not established by any rule in this app.

## Questions

A question gets the status `answered` only when a fixed rule reads the answer from recorded values. A question that was asked is not an answered one. What gives no question of its own is counted with its reason under "No question of its own", and stays in the journal.

## Example: CVE-2026-134923

Before, from the export of 25 December 2026: "CVE Program and NVD show different values for “CVSS v3.1 vector” of CVE-2026-150432 … This may indicate information loss". The base score was the same.

After, from the same values:

> **For at least 3 days, the CVE record of CVE-2026-134923 said that packages are affected without naming the versions.**
>
> - 21 December 2026, 00:28 UTC: It named fence-agents-remediation-rhel9-operator, machine-deletion-remediation-rhel9-operator, self-node-remediation-rhel8-operator and 2 more: for 4, every version is affected; for 1, not affected.
> - 21 December 2026, 06:02 UTC: For 4 packages a fixed version was named, next to entries that still counted every version.
> - 24 December 2026, 23:45 UTC: Every affected package now has a fixed version: 14 in total, for 4 packages.

With the whole history of the record, as Signal Trace reads it, the period is 12 days and the account has seven steps.
