# Result, 24 December 2026, 22:39 UTC

Run [51679840736](https://github.com/E-AI-MODEL/finding-and-footnote/actions/runs/51679840736); numbers and examples in `result.json`. One run, no step failed.

| Kind | Looked at | Hits | By the yardstick |
|---|---:|---:|---|
| New | last update | 2 | fast |
| Exploited | 1867 | 48 added in 14 days | fast (0.2 MB) |
| Withdrawn | 100 newest | 78 in 30 days | fast (0.04 MB) |
| CISA and NVD disagree (due date, date added, action) | 1861 | 0 | prepared list (2.7 MB); **empty** |
| Maker and NVD disagree on CVSS, KEV | 293 with both | 154 | prepared list |
| Maker and NVD disagree on CVSS, changed in four days | 171 with both | 156 | prepared list |
| Left out, KEV | 1869 | 33 | prepared list (1869 files) |
| Left out, changed in four days | 1158 with an NVD product list | 2 | prepared list |
| Quiet: exploited and not analysed by NVD | 1869 | 0 | prepared list; **empty** |
| Quiet: changed in four days, no product list at NVD | 5556 | 4398 | prepared list |

- Preparing all of it took under half a minute of reading on the runner.
- The last row was not in the plan. It came out of the count of records that the "left out" rule could not judge.
- A CVSS difference is common, so it is no signal by itself.
- Several "left out" hits are one pattern: iPadOS named next to a listed iOS. That can be Apple's way of writing. Others may be a mention, not a product (CVE-2017-8540 and Exchange Server). They are starting points, not findings.
- The two pools overlap, so their counts must not be added up.

## Correction, 24 December 2026

"CISA and NVD disagree: 0" is wrong as a conclusion. The measurement only asked whether NVD lacks something that CISA lists. The
numbers above already show the other direction: NVD held 1869 entries as exploited, CISA 1867. Read by hand on 24 December, NVD still
presents CVE-2026-80325 and CVE-2026-80326 (PingIDM) as listed, due 7 December. CISA's catalogue held them in version 2026.12.17 and
no longer in 2026.12.18, and CISA says why. A check in one direction cannot see what was taken back.
