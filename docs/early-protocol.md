# Early news: how it is measured

Written on 25 December 2026, before the first live run. The rules below are not changed after a result is known.

## Question

Does Nuggets show a vulnerability that is used in attacks before CISA puts it on its list, and how many does it miss?

## Rules

- **Runs.** Every Nuggets result, or Discovery, that is kept with "Keep the evidence" from the publication of this version on, at least one a day for 30 days. A day without a run stays in the period: what was added that day counts as missed.
- **Ours.** The first day on which a kept result holds the record in an item of the kind `attacked`. The checksum of the file binds that day to the evidence.
- **Theirs.** `dateAdded` in CISA's list, read after the period. The list gives a day and no time, so the same day is a draw, never a lead.
- **Counted.** Earlier, same day, later, not on the list, and missed: every addition of the period that no result held. `backend/scripts/early_score.py` counts all five.
- **No claim** of being earlier in general before 30 days and at least 30 additions, and never without the number that was missed.

## What others do already

- VulnCheck keeps its own list of exploited vulnerabilities and says that it is on average weeks ahead of CISA. A lead on CISA is therefore no lead on everybody. Comparing with that list needs an account; it is a second round with the same rules.
- Terra Security studied incomplete fixes over all CVE records in 2026. That kind of news is not unique to this app. What this app adds is a check for one record that anybody can run, with the versions and files behind it. Whether nobody else offers that has not been established.

## Look-back, not evidence of a lead

Discovery was replayed for 16 days, 10 up to and including 25 December 2026, once a day at 16:30 UTC over three days, on the public history of the CVE list. NVD's answers were rebuilt from that history.

| | |
|---|---|
| Added to CISA's list in the period | 48 |
| Shown at least a day earlier | 2 (Quantum CatDV, 2 days) |
| Same day | 6 |
| Later | 4 |
| Missed | 36 |
| Shown and not on the list of 23 December | 2 (Forgejo, a Joomla extension) |

The careful wording of Apple ("may have been exploited") was added after a first pass had missed it, on these same days, so the six is not an independent figure.

Most of what was missed cannot be found this way: the CVE record itself does not mention attacks. The makers and others say it elsewhere, such as on their own advisory pages. Those pages are the next source to add.
