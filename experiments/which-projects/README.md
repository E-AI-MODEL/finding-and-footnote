# Which projects does Agent Trace follow? Protocol

Written and committed before any CVE below was chosen or searched. PR #30 changed the choice of projects after one case,
`CVE-2026-143945`. That case is left out here. The question: does the change also help on CVEs nobody looked at?

## Choice of CVEs

1. All advisories in `github/advisory-database`, `advisories/github-reviewed/2026`, published from 2026-10-01 up to and including 2026-12-18, severity HIGH or CRITICAL, not withdrawn, with a CVE number.
2. Order: SHA-256 of `which-projects|<CVE>`, ascending.
3. Walk that order and count the public issues that name the CVE. Take the first 5 with more than 20 ("many") and the first 5 with 1 to 20 ("few"). Stop after 200 candidates. A group that is not full is reported as such and not filled in another way.

"Many" is where the old limit of 20 results can cut something off. "Few" is where the change should make little difference.

## Three ways to choose

- **old**: the code of `5b769e8` (live now).
- **new**: the code of `affc125` (PR #30).
- **hash**: three projects from what the new way collected, in the order of a hash. This shows what chance gives.

The real selection code of both versions runs on real search replies. Only the reading of each project afterwards is replaced by the counts below.

## What is counted

A followed project **acted** when at least one of these stands in GitHub, for something that names the CVE:

- a merged pull request;
- an issue closed as completed;
- an issue linked to a pull request.

The new way sorts on merged pull requests itself, so that part is partly circular. The last two are therefore also counted alone (**issue facts**). Merged pull requests opened by a bot are counted separately.
A project without any of these is counted as **no visible action**. That does not say that nothing happened.

## Decision, fixed beforehand

PR #30 is clearly better when all of these hold; otherwise it is changed or withdrawn:

1. at least 3 more followed projects acted than with the old way, over all CVEs;
2. it is better on more CVEs than it is worse;
3. it is at least as high as the old way on issue facts alone;
4. it is higher than the hash way.

Failed requests are reported as failed and never counted as "no action". Ten CVEs show a direction, not a general rate.

# Outcome of round 1

`result.json`. Over ten CVEs 10 of 28 followed projects acted with the old way, 25 of 28 with the new way and 11 of 30 by hash. On issue facts alone the new way had 7, the old way 8. **Condition 3 fails, so by the rule above PR #30 is not clearly better.** Much of the gain is the circular part: the new way sorts on merged pull requests.

What was lost: for CVE-2026-115775 `eea/eea-ai-mission-aipossible`, with a completed issue, a linked issue and merged pull requests; for CVE-2026-119179 `Losant/cosa` and `Losant/edge-agent`, each with a completed issue. All three were in the replies. Merged version updates came before them.

# Round 2, written before its CVEs were chosen or searched

The change: after a kept flag and projects with both an issue and a pull request, projects with an issue (answered first) and projects with a pull request (merged first) take turns. Whether an issue was completed or linked is not used in the order, so condition 3 stays a check from outside.

The same advisories, order, groups, counts and four conditions. The walk goes on after the CVEs of round 1, so all ten are new. There is no round 3 on this change: when a condition fails, that is the outcome.

# Outcome of round 2

`result-2.json`, ten new CVEs, no failed requests. Acted: old 17 of 27, new 22 of 27, hash 15 of 28. Better on 3 CVEs, worse on 0, the same on 7. Issue facts alone: old 15, new 14.

**Condition 3 fails again, by one project. By the rule fixed beforehand PR #30 is not clearly better.** The gain is in projects that merged a pull request naming the CVE. That is real action, but it is also what the new way looks for. It found no more projects with a completed or linked issue. All gain is in the group with more than 20 issues; in the other group the totals are equal (7 and 7).

Not measured: whether the trace that comes out tells the reader more. The projects were counted, not read.
