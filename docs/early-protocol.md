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

## Changed on 25 December 2026, still before the first live run

`attacked` now also takes what Microsoft lists as exploited, what the severity code of a record says (E:A, E:F, E:H), and what other lists add that CIRCL in Luxembourg passes on. The rules above stay as they are. What stands on another list was found by that list, not by this app; the item names it.

## What was tried and left out

CISA's own note "Exploitation: active" in a CVE record looked like an early sign, because it stands there hours before the record's own KEV mark. Against the real release times of the list it is no lead: for 55 additions since 7 December 2026 it came later in most cases, with a median of 0.9 hours after the list.

## The mark of the publisher

Added on 26 December 2026. A publisher can put the mark `x_known-exploited-vulnerability` on its own CVE record. The app did not read it, and once said "Previdian says so, not the record" about a record that carried it.

Measured on the CVE list from 7 to 25 December 2026, with the lists that CIRCL passes on:

| | |
|---|---|
| Records of 2026 with the mark | 137, of which 125 say it nowhere else in the record |
| Marks set in the period | 38, of which 31 on a record that stood there without it |
| Of those on Previdian's list | 37, between 6 and 25 minutes after the mark (median 12) |
| Passed on by CIRCL | 24 to 27 hours after the mark reached the CVE list |
| On CISA's list on 23 December | none yet |

NVD does not pass the mark on: its list of tags was empty in all six marked records that were looked up on 26 December 2026 (CVE-2026-95606, 54814, 59526, 138438, 151466 and 155818), also where it had taken over the other changes of that same day. Six records are no rule. The app says it per record, and only when it has read NVD's copy.

So Previdian is counted as following the mark, not as a second source. Why it follows so closely was not established. There is no lead on CISA to report: none of these 38 was on its list.

**What is news.** A mark that has just been set, or a new record with one. A mark that has stood there is no news; somebody who asks about that record does get it as an answer. Marks that one publisher sets within 15 minutes on three or more records are one item, with the rule that Discovery already had for changes in bulk. On 21 December Patchstack set 12 that way.

**What was tried and left out.** Looking for new marks in the commits themselves. It would find 31 of 37 in the last day before CIRCL has them, for about 26 more requests in every run (at most 52). That makes Nuggets slower for some two records a day, mostly plugins of WordPress. The mark is read wherever a record is read already, in every function.

## Attacked before, critical again

`fresh` picks critical records that need no account and no click, of a maker on CISA's list, products that were attacked before first, three makers at most. `backend/scripts/early_look_back.py` measures it with the code of the app. The rule was chosen on the last period; the other two were not used for that.

| Period of 2026 | Records shown | On the list later | One in | Median lead |
|---|---|---|---|---|
| 1 June to 14 October | 973 | 20 | 49 | 6.5 days |
| 1 January to 31 May | 306 | 11 | 28 | 7 days |
| 15 October to 20 December (chosen on) | 310 | 11 | 28 | 3 days |

The rule before this one (large makers, at most three a day) found 9 in the first period and one in 214. Two limits: the look-back reads every record, while a run follows ten, and it counts ratings in CVSS 4 that the run cannot search for. A sign that comes true once in 28 to 49 times is a reason to check whether you use the product, not a prediction.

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
