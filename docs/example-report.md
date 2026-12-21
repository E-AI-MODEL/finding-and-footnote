# SIL Explorer report: Example Widget Flaw

Verified against the sources on 26 January 2030, 12:00 UTC. Engine NGBSE20.3 at commit abe9474f46ad8dbd976ba674055d6fdd9c93deb5.

## 1. Executive summary

example/alerts (GitHub issue #7) still shows the old remediation due date 22 January 2030 for CVE-2030-12345; CISA KEV now lists 1 February 2030.

Note: A GitHub issue naming this ID does not prove that its owner takes data from this source.

- Outcome: Different value
- Source relation: Compared; propagation not proven. Compared only; propagation between these sources is not proven.
- Scope checked: Checked: CVE-2030-12345.
- Query: CVE-2030-12345
- Field asked: not limited to one field
- Sources named: none
- Window: changes of the last 30 days
- Records checked: CVE-2030-12345

### Key facts

| Fact | Value | Source | Sources agree |
| --- | --- | --- | --- |
| Actively exploited | Yes, on CISA KEV since 1 January 2030 | CISA KEV (cisa.gov) https://www.cisa.gov/known-exploited-vulnerabilities-catalog | yes |
| Remediation due date | 1 February 2030 | CISA KEV (cisa.gov) https://www.cisa.gov/known-exploited-vulnerabilities-catalog | yes |
| Known ransomware use | Unknown | CISA KEV (cisa.gov) https://www.cisa.gov/known-exploited-vulnerabilities-catalog | yes |
| Required action | Apply updates per vendor instructions. | CISA KEV (cisa.gov) https://www.cisa.gov/known-exploited-vulnerabilities-catalog | yes |

## 2. Comparison

1 cross-source discrepancy, 1 version change, 0 terminology differences, 13 equal.

### Cross-source discrepancies

| # | Field | Record | Result | Values | Relation | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Remediation due date | CVE-2030-12345 | Still shows the old value | Source A CISA KEV (GitHub mirror): 2030-02-01 / Source B example/alerts (GitHub issue #7): shows the old date 2030-01-22 | Compared; propagation not proven | E2, E9 |

### Version changes

| # | Field | Record | Result | Values | Relation | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| 2 | Remediation due date | CVE-2030-12345 | Changed | Earlier version CISA KEV (GitHub mirror): 2030-01-22 / Later version CISA KEV (GitHub mirror): 2030-02-01 | Version change (same source, earlier and later version) | E17, E2 |

### Equal values

| # | Field | Record | Result | Values | Relation | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| 3 | Remediation due date | CVE-2030-12345 | Equal | Primary source CISA KEV (cisa.gov): 2030-02-01 / Downstream CISA KEV (GitHub mirror): 2030-02-01 | Proven propagation: The GitHub mirror follows the catalog on cisa.gov | E1, E2 |
| 4 | On CISA KEV catalog | CVE-2030-12345 | Equal | Primary source CISA KEV (cisa.gov): true / Downstream CISA KEV (GitHub mirror): true | Proven propagation: The GitHub mirror follows the catalog on cisa.gov | E5, E20 |
| 5 | Added to CISA KEV | CVE-2030-12345 | Equal | Upstream source CISA KEV (GitHub mirror): 2030-01-01 / Downstream CISA KEV (GitHub mirror, CSV): 2030-01-01 | Proven propagation: Same catalog in two file formats | E7, E10 |
| 6 | Required action | CVE-2030-12345 | Equal | Primary source CISA KEV (cisa.gov): Apply updates per vendor instructions. / Downstream CISA KEV (GitHub mirror): Apply updates per vendor instructions. | Proven propagation: The GitHub mirror follows the catalog on cisa.gov | E8, E11 |
| 7 | Known ransomware use | CVE-2030-12345 | Equal | Primary source CISA KEV (cisa.gov): Unknown / Downstream CISA KEV (GitHub mirror): Unknown | Proven propagation: The GitHub mirror follows the catalog on cisa.gov | E14, E21 |
| 8 | Remediation due date | CVE-2030-12345 | Equal | Upstream source CISA KEV (GitHub mirror): 2030-02-01 / Downstream CISA KEV (GitHub mirror, CSV): 2030-02-01 | Proven propagation: Same catalog in two file formats | E2, E3 |
| 9 | Remediation due date | CVE-2030-12345 | Equal | Upstream source CISA KEV (GitHub mirror): 2030-02-01 / Downstream NVD: 2030-02-01 | Proven propagation: NVD shows KEV data from CISA | E2, E15 |
| 10 | Known ransomware use | CVE-2030-12345 | Equal | Upstream source CISA KEV (GitHub mirror): Unknown / Downstream CISA KEV (GitHub mirror, CSV): Unknown | Proven propagation: Same catalog in two file formats | E21, E19 |
| 11 | Required action | CVE-2030-12345 | Equal | Upstream source CISA KEV (GitHub mirror): Apply updates per vendor instructions. / Downstream NVD: Apply updates per vendor instructions. | Proven propagation: NVD shows KEV data from CISA | E11, E16 |
| 12 | Added to CISA KEV | CVE-2030-12345 | Equal | Primary source CISA KEV (cisa.gov): 2030-01-01 / Downstream CISA KEV (GitHub mirror): 2030-01-01 | Proven propagation: The GitHub mirror follows the catalog on cisa.gov | E13, E7 |
| 13 | Added to CISA KEV | CVE-2030-12345 | Equal | Upstream source CISA KEV (GitHub mirror): 2030-01-01 / Downstream NVD: 2030-01-01 | Proven propagation: NVD shows KEV data from CISA | E7, E12 |
| 14 | On CISA KEV catalog | CVE-2030-12345 | Equal | Upstream source CISA KEV (GitHub mirror): true / Downstream CISA KEV (GitHub mirror, CSV): true | Proven propagation: Same catalog in two file formats | E20, E18 |
| 15 | Vulnerability name | CVE-2030-12345 | Equal | Upstream source CISA KEV (GitHub mirror): Example Widget Flaw / Downstream NVD: Example Widget Flaw | Proven propagation: NVD shows KEV data from CISA | E6, E4 |

### Details per comparison

#### 1. example/alerts (GitHub issue #7) still shows the old remediation due date 22 January 2030 for CVE-2030-12345; CISA KEV now lists 1 February 2030.

- Result: Still shows the old value · Remediation due date · CVE-2030-12345
- Relation: Compared; propagation not proven
- Source A, CISA KEV (GitHub mirror): 2030-02-01
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E2
  https://github.com/cisagov/kev-data/blob/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.json
- Source B, example/alerts (GitHub issue #7): shows the old date 2030-01-22
  published 10 January 2030 · version of 10 January 2030 · retrieved 21 December 2026, 20:34 UTC · evidence E9
  https://github.com/example/alerts/issues/7
- Note: A GitHub issue naming this ID does not prove that its owner takes data from this source.
- Note: The issue was opened before the change, is still open and shows only the old date.

#### 2. CISA KEV changed the remediation due date of CVE-2030-12345 from 22 January 2030 to 1 February 2030.

- Result: Changed · Remediation due date · CVE-2030-12345
- Relation: Version change (same source, earlier and later version)
- Earlier version, CISA KEV (GitHub mirror): 2030-01-22
  version of 3 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E17
  https://github.com/cisagov/kev-data/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/known_exploited_vulnerabilities.json
- Later version, CISA KEV (GitHub mirror): 2030-02-01
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E2
  https://github.com/cisagov/kev-data/blob/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.json
- Note: Changed in the last 7 days
- Note: The timestamp is when the change was recorded, not when the source decided on it.
- Note: The change happened between 2030-01-03T08:00:00+00:00 and 2030-01-25T08:00:00+00:00. The versions in between were not checked.

#### 3. CISA KEV (cisa.gov) and CISA KEV (GitHub mirror) show the same value for the remediation due date of CVE-2030-12345: 1 February 2030.

- Result: Equal · Remediation due date · CVE-2030-12345
- Relation: Proven propagation: The GitHub mirror follows the catalog on cisa.gov (documentation: https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- Primary source, CISA KEV (cisa.gov): 2030-02-01
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E1
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Downstream, CISA KEV (GitHub mirror): 2030-02-01
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E2
  https://github.com/cisagov/kev-data/blob/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.json

#### 4. CISA KEV (cisa.gov) and CISA KEV (GitHub mirror) show the same value for the CISA KEV listing of CVE-2030-12345: true.

- Result: Equal · On CISA KEV catalog · CVE-2030-12345
- Relation: Proven propagation: The GitHub mirror follows the catalog on cisa.gov (documentation: https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- Primary source, CISA KEV (cisa.gov): true
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E5
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Downstream, CISA KEV (GitHub mirror): true
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E20
  https://github.com/cisagov/kev-data/blob/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.json

#### 5. CISA KEV (GitHub mirror) and CISA KEV (GitHub mirror, CSV) show the same value for the date added to the CISA KEV catalog of CVE-2030-12345: 1 January 2030.

- Result: Equal · Added to CISA KEV · CVE-2030-12345
- Relation: Proven propagation: Same catalog in two file formats (documentation: https://github.com/cisagov/kev-data)
- Upstream source, CISA KEV (GitHub mirror): 2030-01-01
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E7
  https://github.com/cisagov/kev-data/blob/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.json
- Downstream, CISA KEV (GitHub mirror, CSV): 2030-01-01
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E10
  https://github.com/cisagov/kev-data/blob/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.csv

#### 6. CISA KEV (cisa.gov) and CISA KEV (GitHub mirror) show the same value for the required action of CVE-2030-12345: Apply updates per vendor instructions..

- Result: Equal · Required action · CVE-2030-12345
- Relation: Proven propagation: The GitHub mirror follows the catalog on cisa.gov (documentation: https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- Primary source, CISA KEV (cisa.gov): Apply updates per vendor instructions.
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E8
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Downstream, CISA KEV (GitHub mirror): Apply updates per vendor instructions.
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E11
  https://github.com/cisagov/kev-data/blob/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.json

#### 7. CISA KEV (cisa.gov) and CISA KEV (GitHub mirror) show the same value for the ransomware flag of CVE-2030-12345: Unknown.

- Result: Equal · Known ransomware use · CVE-2030-12345
- Relation: Proven propagation: The GitHub mirror follows the catalog on cisa.gov (documentation: https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- Primary source, CISA KEV (cisa.gov): Unknown
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E14
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Downstream, CISA KEV (GitHub mirror): Unknown
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E21
  https://github.com/cisagov/kev-data/blob/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.json

#### 8. CISA KEV (GitHub mirror) and CISA KEV (GitHub mirror, CSV) show the same value for the remediation due date of CVE-2030-12345: 1 February 2030.

- Result: Equal · Remediation due date · CVE-2030-12345
- Relation: Proven propagation: Same catalog in two file formats (documentation: https://github.com/cisagov/kev-data)
- Upstream source, CISA KEV (GitHub mirror): 2030-02-01
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E2
  https://github.com/cisagov/kev-data/blob/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.json
- Downstream, CISA KEV (GitHub mirror, CSV): 2030-02-01
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E3
  https://github.com/cisagov/kev-data/blob/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.csv

#### 9. CISA KEV and NVD show the same value for the remediation due date of CVE-2030-12345: 1 February 2030.

- Result: Equal · Remediation due date · CVE-2030-12345
- Relation: Proven propagation: NVD shows KEV data from CISA (documentation: https://nvd.nist.gov/developers/vulnerabilities)
- Upstream source, CISA KEV (GitHub mirror): 2030-02-01
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E2
  https://github.com/cisagov/kev-data/blob/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.json
- Downstream, NVD: 2030-02-01
  published 1 January 2030 · version of 20 January 2030 · retrieved 21 December 2026, 20:34 UTC · evidence E15
  https://nvd.nist.gov/vuln/detail/CVE-2030-12345

#### 10. CISA KEV (GitHub mirror) and CISA KEV (GitHub mirror, CSV) show the same value for the ransomware flag of CVE-2030-12345: Unknown.

- Result: Equal · Known ransomware use · CVE-2030-12345
- Relation: Proven propagation: Same catalog in two file formats (documentation: https://github.com/cisagov/kev-data)
- Upstream source, CISA KEV (GitHub mirror): Unknown
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E21
  https://github.com/cisagov/kev-data/blob/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.json
- Downstream, CISA KEV (GitHub mirror, CSV): Unknown
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E19
  https://github.com/cisagov/kev-data/blob/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.csv

#### 11. CISA KEV and NVD show the same value for the required action of CVE-2030-12345: Apply updates per vendor instructions..

- Result: Equal · Required action · CVE-2030-12345
- Relation: Proven propagation: NVD shows KEV data from CISA (documentation: https://nvd.nist.gov/developers/vulnerabilities)
- Upstream source, CISA KEV (GitHub mirror): Apply updates per vendor instructions.
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E11
  https://github.com/cisagov/kev-data/blob/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.json
- Downstream, NVD: Apply updates per vendor instructions.
  published 1 January 2030 · version of 20 January 2030 · retrieved 21 December 2026, 20:34 UTC · evidence E16
  https://nvd.nist.gov/vuln/detail/CVE-2030-12345

#### 12. CISA KEV (cisa.gov) and CISA KEV (GitHub mirror) show the same value for the date added to the CISA KEV catalog of CVE-2030-12345: 1 January 2030.

- Result: Equal · Added to CISA KEV · CVE-2030-12345
- Relation: Proven propagation: The GitHub mirror follows the catalog on cisa.gov (documentation: https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- Primary source, CISA KEV (cisa.gov): 2030-01-01
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E13
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Downstream, CISA KEV (GitHub mirror): 2030-01-01
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E7
  https://github.com/cisagov/kev-data/blob/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.json

#### 13. CISA KEV and NVD show the same value for the date added to the CISA KEV catalog of CVE-2030-12345: 1 January 2030.

- Result: Equal · Added to CISA KEV · CVE-2030-12345
- Relation: Proven propagation: NVD shows KEV data from CISA (documentation: https://nvd.nist.gov/developers/vulnerabilities)
- Upstream source, CISA KEV (GitHub mirror): 2030-01-01
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E7
  https://github.com/cisagov/kev-data/blob/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.json
- Downstream, NVD: 2030-01-01
  published 1 January 2030 · version of 20 January 2030 · retrieved 21 December 2026, 20:34 UTC · evidence E12
  https://nvd.nist.gov/vuln/detail/CVE-2030-12345

#### 14. CISA KEV (GitHub mirror) and CISA KEV (GitHub mirror, CSV) show the same value for the CISA KEV listing of CVE-2030-12345: true.

- Result: Equal · On CISA KEV catalog · CVE-2030-12345
- Relation: Proven propagation: Same catalog in two file formats (documentation: https://github.com/cisagov/kev-data)
- Upstream source, CISA KEV (GitHub mirror): true
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E20
  https://github.com/cisagov/kev-data/blob/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.json
- Downstream, CISA KEV (GitHub mirror, CSV): true
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E18
  https://github.com/cisagov/kev-data/blob/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.csv

#### 15. CISA KEV and NVD show the same value for the vulnerability name of CVE-2030-12345: Example Widget Flaw.

- Result: Equal · Vulnerability name · CVE-2030-12345
- Relation: Proven propagation: NVD shows KEV data from CISA (documentation: https://nvd.nist.gov/developers/vulnerabilities)
- Upstream source, CISA KEV (GitHub mirror): Example Widget Flaw
  version of 25 January 2030, 08:00 UTC · retrieved 21 December 2026, 20:34 UTC · evidence E6
  https://github.com/cisagov/kev-data/blob/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.json
- Downstream, NVD: Example Widget Flaw
  published 1 January 2030 · version of 20 January 2030 · retrieved 21 December 2026, 20:34 UTC · evidence E4
  https://nvd.nist.gov/vuln/detail/CVE-2030-12345

## 3. Sources checked

Publication timeline (order in time, not a propagation path): NVD (1 January 2030) · CISA KEV added (1 January 2030)

| Source | State | Detail |
| --- | --- | --- |
| CISA KEV | Checked | 4 versions checked |
| GitHub Advisory Database | Nothing found | Nothing found at this source |
| CVE Program | Checked | 1 version checked |
| NVD | Checked | 1 version checked |
| OSV.dev | Nothing found | Nothing found at this source |
| GitHub issues | Checked | 1 issue read |

### API call summary

| Publisher | Host | Retrieved | Failed |
| --- | --- | --- | --- |
| GitHub | api.github.com | 16 | – |
| OSV.dev | api.osv.dev | 0 | – |
| CVE Program | cveawg.mitre.org | 1 | – |
| GitHub (files) | raw.githubusercontent.com | 3 | – |
| NVD | services.nvd.nist.gov | 2 | – |
| CISA | www.cisa.gov | 1 | – |

24 requests in total, 55 recorded values, 2 rounds.

### Not established

- Which source a security team used, and what that team saw or did.
- Whether what a source states is technically correct. You see only what it states.
- Why the source changed the record.
- Whether the owners of the GitHub issues checked take their data from this source.
- Equal means equal in what was checked. Sources that copy from each other do not count as independent confirmation.

### Open questions

- Why was “remediation due date” of CVE-2030-12345 changed? The source gives no reason.
- Does example/alerts take its data on CVE-2030-12345 from this source? That is not proven.

## 4. Evidence

| ID | Source | Field | Value | Version date | Retrieved | Commit / SHA-256 | Link |
| --- | --- | --- | --- | --- | --- | --- | --- |
| E1 | CISA KEV (cisa.gov) (CVE-2030-12345) | Remediation due date | 2030-02-01 | 2030-01-25T08:00:00+00:00 | 2026-12-21T20:34:02.631810+00:00 | no fixed commit; sha256 4ab254d2ea5164bcbcd431524bb2451c01c1815ded8c77f3fac99b59bc9deabf | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json |
| E2 | CISA KEV (GitHub mirror) (CVE-2030-12345) | Remediation due date | 2030-02-01 | 2030-01-25T08:00:00+00:00 | 2026-12-21T20:34:02.631810+00:00 | commit bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb; sha256 4ab254d2ea5164bcbcd431524bb2451c01c1815ded8c77f3fac99b59bc9deabf | https://raw.githubusercontent.com/cisagov/kev-data/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.json |
| E3 | CISA KEV (GitHub mirror, CSV) (CVE-2030-12345) | Remediation due date | 2030-02-01 | 2030-01-25T08:00:00+00:00 | 2026-12-21T20:34:02.622294+00:00 | commit bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb; sha256 a0dcc3893b0829b76a8497be08c546f3b8ed9aea38d5d6215fe9908a9e3c0e30 | https://raw.githubusercontent.com/cisagov/kev-data/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.csv |
| E4 | NVD (CVE-2030-12345) | Vulnerability name | Example Widget Flaw | 2030-01-20T00:00:00+00:00 | 2026-12-21T20:34:02.692104+00:00 | no fixed commit; sha256 4566abd10d25237f3f4bbf314bec41bd147369ab3f42cb0670d21e318ee31b16 | https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2030-12345 |
| E5 | CISA KEV (cisa.gov) (CVE-2030-12345) | On CISA KEV catalog | true | 2030-01-25T08:00:00+00:00 | 2026-12-21T20:34:02.631810+00:00 | no fixed commit; sha256 4ab254d2ea5164bcbcd431524bb2451c01c1815ded8c77f3fac99b59bc9deabf | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json |
| E6 | CISA KEV (GitHub mirror) (CVE-2030-12345) | Vulnerability name | Example Widget Flaw | 2030-01-25T08:00:00+00:00 | 2026-12-21T20:34:02.631810+00:00 | commit bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb; sha256 4ab254d2ea5164bcbcd431524bb2451c01c1815ded8c77f3fac99b59bc9deabf | https://raw.githubusercontent.com/cisagov/kev-data/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.json |
| E7 | CISA KEV (GitHub mirror) (CVE-2030-12345) | Added to CISA KEV | 2030-01-01 | 2030-01-25T08:00:00+00:00 | 2026-12-21T20:34:02.631810+00:00 | commit bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb; sha256 4ab254d2ea5164bcbcd431524bb2451c01c1815ded8c77f3fac99b59bc9deabf | https://raw.githubusercontent.com/cisagov/kev-data/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.json |
| E8 | CISA KEV (cisa.gov) (CVE-2030-12345) | Required action | Apply updates per vendor instructions. | 2030-01-25T08:00:00+00:00 | 2026-12-21T20:34:02.631810+00:00 | no fixed commit; sha256 4ab254d2ea5164bcbcd431524bb2451c01c1815ded8c77f3fac99b59bc9deabf | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json |
| E9 | example/alerts (GitHub issue #7) (CVE-2030-12345) | GitHub issue text | open | 2030-01-10T00:00:00+00:00 | 2026-12-21T20:34:02.768890+00:00 | no fixed commit; sha256 1457c4d70f900f1a8aa7b76d1e381ae78281695e5d331983ff41352f171fa46d | https://github.com/example/alerts/issues/7 |
| E10 | CISA KEV (GitHub mirror, CSV) (CVE-2030-12345) | Added to CISA KEV | 2030-01-01 | 2030-01-25T08:00:00+00:00 | 2026-12-21T20:34:02.622294+00:00 | commit bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb; sha256 a0dcc3893b0829b76a8497be08c546f3b8ed9aea38d5d6215fe9908a9e3c0e30 | https://raw.githubusercontent.com/cisagov/kev-data/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.csv |
| E11 | CISA KEV (GitHub mirror) (CVE-2030-12345) | Required action | Apply updates per vendor instructions. | 2030-01-25T08:00:00+00:00 | 2026-12-21T20:34:02.631810+00:00 | commit bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb; sha256 4ab254d2ea5164bcbcd431524bb2451c01c1815ded8c77f3fac99b59bc9deabf | https://raw.githubusercontent.com/cisagov/kev-data/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.json |
| E12 | NVD (CVE-2030-12345) | Added to CISA KEV | 2030-01-01 | 2030-01-20T00:00:00+00:00 | 2026-12-21T20:34:02.692104+00:00 | no fixed commit; sha256 4566abd10d25237f3f4bbf314bec41bd147369ab3f42cb0670d21e318ee31b16 | https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2030-12345 |
| E13 | CISA KEV (cisa.gov) (CVE-2030-12345) | Added to CISA KEV | 2030-01-01 | 2030-01-25T08:00:00+00:00 | 2026-12-21T20:34:02.631810+00:00 | no fixed commit; sha256 4ab254d2ea5164bcbcd431524bb2451c01c1815ded8c77f3fac99b59bc9deabf | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json |
| E14 | CISA KEV (cisa.gov) (CVE-2030-12345) | Known ransomware use | Unknown | 2030-01-25T08:00:00+00:00 | 2026-12-21T20:34:02.631810+00:00 | no fixed commit; sha256 4ab254d2ea5164bcbcd431524bb2451c01c1815ded8c77f3fac99b59bc9deabf | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json |
| E15 | NVD (CVE-2030-12345) | Remediation due date | 2030-02-01 | 2030-01-20T00:00:00+00:00 | 2026-12-21T20:34:02.692104+00:00 | no fixed commit; sha256 4566abd10d25237f3f4bbf314bec41bd147369ab3f42cb0670d21e318ee31b16 | https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2030-12345 |
| E16 | NVD (CVE-2030-12345) | Required action | Apply updates per vendor instructions. | 2030-01-20T00:00:00+00:00 | 2026-12-21T20:34:02.692104+00:00 | no fixed commit; sha256 4566abd10d25237f3f4bbf314bec41bd147369ab3f42cb0670d21e318ee31b16 | https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2030-12345 |
| E17 | CISA KEV (GitHub mirror) (CVE-2030-12345) | Remediation due date | 2030-01-22 | 2030-01-03T08:00:00+00:00 | 2026-12-21T20:34:02.610211+00:00 | commit aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; sha256 6fd3ece5e3e9957836401590c8593e435b38886cd99a1b2b730debba5187a61f | https://raw.githubusercontent.com/cisagov/kev-data/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/known_exploited_vulnerabilities.json |
| E18 | CISA KEV (GitHub mirror, CSV) (CVE-2030-12345) | On CISA KEV catalog | true | 2030-01-25T08:00:00+00:00 | 2026-12-21T20:34:02.622294+00:00 | commit bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb; sha256 a0dcc3893b0829b76a8497be08c546f3b8ed9aea38d5d6215fe9908a9e3c0e30 | https://raw.githubusercontent.com/cisagov/kev-data/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.csv |
| E19 | CISA KEV (GitHub mirror, CSV) (CVE-2030-12345) | Known ransomware use | Unknown | 2030-01-25T08:00:00+00:00 | 2026-12-21T20:34:02.622294+00:00 | commit bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb; sha256 a0dcc3893b0829b76a8497be08c546f3b8ed9aea38d5d6215fe9908a9e3c0e30 | https://raw.githubusercontent.com/cisagov/kev-data/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.csv |
| E20 | CISA KEV (GitHub mirror) (CVE-2030-12345) | On CISA KEV catalog | true | 2030-01-25T08:00:00+00:00 | 2026-12-21T20:34:02.631810+00:00 | commit bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb; sha256 4ab254d2ea5164bcbcd431524bb2451c01c1815ded8c77f3fac99b59bc9deabf | https://raw.githubusercontent.com/cisagov/kev-data/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.json |
| E21 | CISA KEV (GitHub mirror) (CVE-2030-12345) | Known ransomware use | Unknown | 2030-01-25T08:00:00+00:00 | 2026-12-21T20:34:02.631810+00:00 | commit bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb; sha256 4ab254d2ea5164bcbcd431524bb2451c01c1815ded8c77f3fac99b59bc9deabf | https://raw.githubusercontent.com/cisagov/kev-data/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/known_exploited_vulnerabilities.json |

---

This report stands on its own. A link to a result in SIL Explorer only works in the browser that ran the check.
