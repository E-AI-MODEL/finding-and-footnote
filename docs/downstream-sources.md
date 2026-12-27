# From the record to the scanner and the detection rule

A CVE record gets corrected. This page describes where SIL looks next: the version data a scanner is built from, the public checks for a vulnerability and the rules that detection teams write. It lists what was tested, what was connected and why the rest was not.

![The 17 functions of the security information chain in two routes, with the public sources that SIL reads behind each function.](images/chain-sources.svg)

The functions N01–N17 come from the SIL dossier. The code is in [`receivers.py`](../backend/sil_explorer/receivers.py), the scanner step in [`chain.py`](../backend/sil_explorer/chain.py). NGBSE is unchanged and stays at its pinned commit.

## What was connected

| Source | Function | One request gives | What it adds |
|---|---|---|---|
| [`anchore/nvd-data-overrides`](https://github.com/anchore/nvd-data-overrides), one JSON file per CVE | N10 | The version ranges Anchore wrote for a record NVD has not analysed, and the date of the CVE record it was built from | Whether a corrected version reached the data for Grype |
| Pull requests of [Sigma](https://github.com/SigmaHQ/sigma), [Elastic](https://github.com/elastic/detection-rules), [Splunk](https://github.com/splunk/security_content) and [Microsoft Sentinel](https://github.com/Azure/Azure-Sentinel), one GitHub search | N13 | Number, day and state of each proposal that names the CVE | Who wrote a rule, on which day, and whether it was taken in |
| [`projectdiscovery/nuclei-templates`](https://github.com/projectdiscovery/nuclei-templates), the commit list of one path | N10 | The dates of the versions of a public check | Since when anybody can check for the vulnerability |

Grype's database build turns the Anchore files on: `overrides_enabled: true` in [`.vunnel.yaml`](https://github.com/anchore/grype-db/blob/main/.vunnel.yaml) of grype-db.

### How it runs through the three functions

- **Signal Trace.** When the version list of a record changed, NGBSE records a `temporal_change` gap. Its seed asks whether the Anchore file holds the change. The file names the version of the CVE record it was built from. A file from before the correction gets the state "stopped" after the 72 hours that also apply to NVD. The sentence says what that means: which affected version it still takes for repaired, or which repaired version it still counts as vulnerable. Rules and checks get a row of their own, in the order of their days, with the day CISA listed the record.
- **Discovery.** One search lists the rules proposed in the chosen period. Records that are not on CISA's list come first, then records that several publishers picked up. Three are followed. Two questions can come out: is it used in attacks although CISA does not list it, and when is a proposed rule taken in.
- **Agent Trace.** The list of projects gets the four rule publishers through a search of their own. For CVE-2026-142748 GitHub returned 469 pull requests and SIL reads the first hundred.

A Signal Trace takes up to four extra requests, one of them only after a changed version list. A Discovery takes up to fourteen, within the existing limits.

## Measured on public records

Measured on 27 December 2026 with local copies of the public repositories. The versions are listed [below](#versions-used).

**Corrections that did not reach the scanner data.** Between 12 and 26 December, 90 CVE records got another or an additional first fixed version. Anchore has a file for 46 of them.

| State of the Anchore file | Records | Publishers |
|---|---|---|
| Holds the corrected version | 9 | Linux 8, Python 1 |
| Built from an earlier version of the record, more than 72 hours after the correction | 36 | Linux 23, Python 9, OpenSSL 2, Chrome 2 |
| Built after the correction, with another version | 1 | Linux 1 |

In three of those 36, a version that the maker now calls affected still counts as repaired:

| Record | Corrected on | The record says fixed in | The Anchore file still says |
|---|---|---|---|
| [CVE-2026-95690](https://www.cve.org/CVERecord?id=CVE-2026-95690), OpenSSL | 22 December | 3.0.25, 3.5.11, 4.0.5, 4.1.2 | 3.0.24, 3.5.10, 4.0.4, 4.1.1 |
| [CVE-2026-121481](https://www.cve.org/CVERecord?id=CVE-2026-121481), OpenSSL | 22 December | 4.0.5, 4.1.2 | 4.0.4, 4.1.1 |
| [CVE-2026-12345](https://www.cve.org/CVERecord?id=CVE-2026-12345), Python | 22 December | 3.12.16 | 3.12.15 |

Grype itself was not run. A distribution package is matched with the data of that distribution, so this concerns software that Grype matches by its CPE name.

**First version of a file.** For the 1,387 files of 2026 that changed since 20 December, half were first published more than 142 hours after the CVE record. The date in the file was the update time of the CVE record in 1,319 of them, and older in the other 68.

**Checks and rules next to CISA's list.** CISA listed 137 records between 1 October and 23 December. Nuclei has a check for 54 of them, 24 of which existed on or before the day of listing. Rules in the published sets of Sigma, Elastic or Splunk name 8 of the 137.

**Proposals before the listing.** The search was tried on github.com for seven records. It found a proposal for four:

| Record | First proposal found | Listed by CISA |
|---|---|---|
| CVE-2026-109618 | 21 October (Sentinel), 22 October (Sigma, Elastic, Splunk) | 26 October |
| CVE-2026-145705 | 9 December (Sigma, Elastic) | 16 December |
| CVE-2026-142748 | 9 December (Sigma, Elastic) | 9 December |
| CVE-2026-123158 | 10 November (Sentinel) | 9 November |

For CVE-2026-131524 and CVE-2026-105519 it found nothing, although Splunk publishes rules that name them. For CVE-2026-125615 it found nothing either; Nuclei had a check 18 days before the listing. SIL therefore writes "the earliest proposal found".

**Effect on Discovery.** Same moment, same recorded sources, before and after:

| Period | Requests | Questions | Golden nuggets | Facts over the chain | Fixes in the news |
|---|---|---|---|---|---|
| 3 days | 161 → 167 | 16 → 18 | 0 → 0 | 6 → 9 | 4 → 4 |
| 7 days | 170 → 183 | 16 → 18 | 0 → 1 | 3 → 6 | 12 → 12 |
| 30 days | 137 → 147 | 9 → 11 | 0 → 0 | 0 → 4 | 12 → 12 |

Nothing that was found before went missing. The new nugget is CVE-2026-12345 from the table above. CVE-2026-95690, CVE-2026-12345 and CVE-2026-107784 were also run one by one, and CVE-2026-95690 and CVE-2026-145705 in the app on a phone-size screen (27 and 23 requests).

In these replays the CVE records, Anchore files, dates of checks and CISA's list are the original files. NVD records come from Trivy's copy, which leaves out the maker's version list; that list was put back from the CVE record of the same moment. The answers of the pull request search were typed over from github.com. A run against the live services still has to be done after deployment.

## Endpoints tested

"Clone" means that the public repository was read with git. "Page" means that one address was opened. The shell of this session could not reach the other hosts, which is noted where it matters.

| Endpoint | Tested | Answer | Access and licence | Decision |
|---|---|---|---|---|
| `raw.githubusercontent.com/anchore/nvd-data-overrides/main/data/<year>/<CVE>.json` | Clone, 1,388 files | About 2 KB, largest 18 KB; changed many times a day | Open, CC0 | Connected |
| `api.github.com/search/issues`, four `repo:` terms and one CVE or period | Page on github.com, eight searches | 0 to 14 proposals per record, 9 in a week | GitHub search limit; metadata only | Connected |
| `api.github.com/repos/projectdiscovery/nuclei-templates/commits?path=http/cves/<year>/<CVE>.yaml` | Clone | 858 of 881 checks of 2026 stand at this path | Open, MIT | Connected |
| `nuclei-templates/main/cves.json` | Clone | 5,058 CVEs, 2.6 MB, no dates | Open, MIT | Not needed: the path gives a date for less |
| `aquasecurity/vuln-list-nvd`, `api/<year>/<CVE>.json` | Clone, 90 corrected records | Trivy's copy of NVD, refreshed several times a day | Open, no licence file | Not connected: same status and ranges as NVD, without the maker's version list |
| `aquasecurity/vuln-list` | Clone | Trivy's collected sources | Open, no licence file | Not connected: SIL reads the sources themselves |
| Trivy DB, `ghcr.io/aquasecurity/trivy-db` | Documentation | One OCI artifact with the whole database | Registry token; host not reachable here | Not connected: too large for a browser |
| `grype.anchore.io/databases/v6/latest.json` | Page | Schema 6.1.11, built 26 December from data of 23 December, with a checksum | Open | Not connected: the Anchore file already shows what the build can contain |
| Grype and OSV-Scanner repositories | Clone | Code, releases and tests | Apache 2.0 | Not connected: OSV-Scanner uses OSV.dev, which SIL reads |
| `epr.elastic.co/search?package=security_detection_engine` | Page | Newest version of the rule package, 9.6.6, without a date | Open | Not connected: it cannot be placed in time |
| `elastic/integrations`, `packages/<name>/changelog.yml` | Clone, 21 packages | 2 to 115 KB per package, no dates in the file | Elastic License 2.0 | Not connected, see below |
| Rule files of Sigma, Elastic, Splunk and Sentinel | Clone | 307, 123, 368 and 105 rules name a CVE | DRL 1.1, Elastic License 2.0, Apache 2.0, MIT | Not fetched: only proposals are read |
| SEKOIA Community, Google Chronicle rules, Wiz open-cvdb, CISA Vulnrichment | Clone | Few recent changes, or content already in the CVE record | Mixed | Not connected |

**Finding a rule by its file.** For most rules the CVE is in the text and not in the path: 138 of 187 CVEs at Sigma, 45 of 186 at Splunk, 23 of 100 at Sentinel and 12 of 101 at Elastic have it in the path. The text of the proposals was the best small route found.

**Elastic's importers.** Their changelogs show where updates got lost. `cisa_kevs` 1.13.0 made changed catalogue entries arrive as new documents ([PR 21809](https://github.com/elastic/integrations/pull/21809), merged 7 October 2026). `tenable_io` 4.16.1 reads one hour further back, because findings were skipped. In 30 days, three of the 21 importers had a repair of that kind (`tenable_io`, `ti_flashpoint`, `prisma_cloud`). Watching them costs at least 21 requests per run for something that is not tied to a record.

## Every function, today

| Function | Read now | Open |
|---|---|---|
| N01–N03 First report | Credits, dates and version ranges in CVE and vendor records | Vendor bulletins that appear before a CVE |
| N04 Development and testing | Merged pull requests of a project the visitor chooses | Test results tied to a fix |
| N05 Registration | CVE Program and the history of the CVE list | Identifiers outside CVE and GHSA |
| N06 Publication | GitHub advisories, API and archive; Microsoft; CISA ICS | NCSC CSAF |
| N07 Enrichment | NVD, OSV, EUVD, Red Hat, Ubuntu, SUSE, CVE ADP fields | |
| N08 Threat and severity | CISA KEV, FIRST EPSS, CIRCL's lists, Exploit-DB and Metasploit metadata | |
| N09 Distribution | KEV as JSON, CSV and feed; NVD's copy of the CVE record; public issues with a deadline | Release date of scanner databases; importer changes |
| N10 Matching | **Anchore's version data for Grype; Nuclei checks**; the visitor's software list | Matching results of a scanner in a controlled test |
| N11 Local risk | Version comparison in the visitor's browser | Published VEX statements |
| N12 Prioritization | Public issues and answers in Agent Trace | |
| N13 Instruction | **Rule proposals of four publishers**; CISA's required action; public issues | Rules whose proposal does not name the CVE |
| N14 Release | First fixed version that a record states | Whether the release or package exists |
| N15 Execution | Nothing | Needs the visitor's own environment |
| N16 Verification | Follow-up in a chosen project | Scan before and after a fix, in a controlled test |
| N17 Reassessment | Corrections, withdrawals, carried questions, **and whether a correction reached the scanner data** | Rules that change after a correction: none of the 90 corrected records had one |

## Earlier than NCSC

The proposals give a dated public sign that exists apart from CVE, NVD and CISA. That makes a prospective comparison possible:

1. Run Discovery every day over three days and keep the export. It holds the reference time and the day of each proposal.
2. Collect NCSC's advisories afterwards, with the initial release date in their CSAF files.
3. Compare per CVE the reference time of the first SIL export with that date. Count the records that only one of the two has.

[`early-protocol.md`](early-protocol.md) has the rules for such a measurement. The NCSC host was not reachable from this session, so no comparison was made.

## Versions used

| Repository | Commit | Date |
|---|---|---|
| CVEProject/cvelistV5 | `30d85c7257` | 27 December 2026 |
| anchore/nvd-data-overrides | `078173c` | 27 December 2026 |
| anchore/grype-db | `3b0e9af` | 25 December 2026 |
| anchore/grype | `be23f5f` | 25 December 2026 |
| aquasecurity/vuln-list-nvd | `b16b57d231` | 27 December 2026 |
| aquasecurity/trivy-db | `1d10bfc` | 21 December 2026 |
| google/osv-scanner | `39c075a` | 23 December 2026 |
| projectdiscovery/nuclei-templates | `9e552cf9` | 26 December 2026 |
| SigmaHQ/sigma | `7e5653f` | 22 December 2026 |
| elastic/detection-rules | `ac02ecf` | 23 December 2026 |
| elastic/integrations | `d7d6f39d` | 26 December 2026 |
| splunk/security_content | `f6a6e42` | 21 December 2026 |
| Azure/Azure-Sentinel | `930df484` | 24 December 2026 |
| NGBSE20.3, unchanged | `d6dc0c3e` | |
