# The security information chain

Project SIL follows security information from the first report of a vulnerability to its use in software and security operations. A security bulletin can become a CVE record, a database entry, a scanner match, a detection rule, a work item and an update instruction. Each transfer can change what the next party receives.

The 17 functions below come from the [SIL dossier v4.1](https://github.com/E-AI-MODEL/NGBSE20.3/blob/d6dc0c3ec36ec84e9dacb98a5d949c371c1699ae/experiments/sil-reproduction/Security_Information_Loss_v4.1_EN.json). They describe work, not 17 different organisations. A vendor, a CERT, a scanner or an agent may participate in several functions.

![The security information chain: discovery, reporting and validation branch into information distribution and fix development; both paths meet at execution, followed by verification and feedback.](images/security-information-chain.svg)

The information route starts with a report and follows its representations into operational decisions. The fix delivery route follows the development and delivery of a fix. The routes meet at execution. Feedback can lead to renewed assessment, a corrected advisory or another fix.

## Functions and source coverage

This is the implementation inventory for SIL Explorer at [main c9171ff](https://github.com/E-AI-MODEL/finding-and-footnote/tree/c9171ff7a7e35d22d44dc92dabf17203a56bc253), 27 December 2026. **Current** means a dedicated chain-record function exists; **partial** means related records or functionality exist but the function has no dedicated complete route; **to extend** identifies a research area for which a dedicated route is still needed. These are implementation labels, not coverage percentages.

| Function | What happens here | What SIL reads now | Sources and routes to add or extend |
|---|---|---|---|
| N01 Discovery | A vulnerability is noticed. | Partial: credits, current CVE and vendor signals. | First-party security bulletins and public disclosure feeds, including IBM, Microsoft, Cisco and open-source projects; discovery before a CVE exists. |
| N02 Reporting | The discovery is communicated to a maintainer or coordination body. | Partial: public references, issues and credits. | Public disclosure timelines, vendor PSIRT and CERT advisories; public issue histories. |
| N03 Validation and scope | The affected products, versions and conditions are established. | Partial: affected ranges in CVE, GitHub and NVD; vendor records. | Versioned vendor advisories, CSAF and VEX representations, changes in scope. |
| N04 Remediation development and testing | A fix is developed, amended and tested. | Partial: fix-related record revisions and selected public pull requests. | Maintainer security fix commits, associated public test and release metadata. |
| N05 Registration and maintenance | Identifiers are assigned, and records are updated or withdrawn. | Current: CVE Program, CVE list history, GHSA identifiers. | Alias history, CNA attribution and non-CVE identifiers. |
| N06 Publication and representation | The information is published in advisories and machine-readable formats. | Current: GitHub Advisory API and archive, CVE and supplemental publisher records. | More direct vendor and CERT publications, including NCSC CSAF. |
| N07 Enrichment and normalization | Other databases add or translate fields. | Current: NVD, OSV, EUVD, CVE ADP fields; comparisons of version ranges and selected vector fields. | Additional normalized formats and field-level representation comparisons. |
| N08 Threat and severity assessment | Attack status, severity and likelihood are updated. | Current: CISA KEV, SSVC, CVSS, FIRST EPSS, Microsoft and CISA ICS; public metadata indexes. | More publisher threat status revisions and temporal assessments. |
| N09 Distribution and ingestion | Feeds, databases and products transmit or import the information. | Current: KEV JSON/CSV/feed, GHSA API/archive, OSV and selected NVD routes. | Versioned scanner database snapshots and importer revisions; Elastic integration changes. |
| N10 Asset identification and matching | A product or component is matched to its applicable advisory. | Partial: affected-version logic and visitor-supplied software records. | Public scanner releases, matching tests and reference databases for Grype, Trivy and OSV Scanner. |
| N11 Local risk assessment | Applicability and security relevance are assessed in context. | Partial: version comparison and dated threat/severity context. | Public policy and configuration formats, VEX applicability and controlled replay of decisions. |
| N12 Decision and prioritization | The recipient determines what to investigate or address first. | Partial: public issue discussions and project responses in Agent Trace. | Public prioritization policies and rule lifecycle metadata, selected project decision histories. |
| N13 Instruction and coordination | An advisory becomes a task, instruction or detection rule. | Partial: KEV required action, public issues and pull requests naming a CVE. | Public detection-rule metadata and release history across Elastic, Microsoft Sentinel, Splunk and Sigma; linked work items. |
| N14 Release and patch delivery | The fix becomes available through releases and package channels. | Partial: declared fixed versions and selected merged public changes. | Exact release/tag/package availability, upstream and downstream publication history. |
| N15 Execution | The selected change is applied. | To extend: selected public project action records in Agent Trace. | Public release/deployment receipts where available and controlled execution records for authorised environments. |
| N16 Verification | The system or process is checked after the change. | To extend: selected public follow-up discussions and check metadata. | Public verification artifacts, controlled before/after scanner and configuration checks. |
| N17 Feedback and reassessment | Corrections and new observations trigger another assessment. | Partial: advisory corrections, withdrawals and carried research questions. | Rechecks of downstream source versions, corrected alerts, reopened issues and verification outcomes. |

Current direct chain routes are defined in [`chain.py`](../backend/sil_explorer/chain.py). Related functions also use [`early.py`](../backend/sil_explorer/early.py), [`fixes.py`](../backend/sil_explorer/fixes.py), [`external_sources.py`](../backend/sil_explorer/external_sources.py), [`agent_record.py`](../backend/sil_explorer/agent_record.py), [`agent_downstream.py`](../backend/sil_explorer/agent_downstream.py), [`agent_repo.py`](../backend/sil_explorer/agent_repo.py) and [`sil.mine.ts`](../src/lib/sil.mine.ts).

## Operational information: scanners, detection and response

A single organisation can publish several different kinds of security information. Elastic, for example, has integrations that import information and a separate collection of detection rules. SIL needs to follow the function and the information being transferred, rather than treating Elastic as one step.

| Public project | Where it fits | What to compare next |
|---|---|---|
| [Elastic Integrations](https://github.com/elastic/integrations) | N09 | Importer versions, document identity and updated records. See [PR 21809](https://github.com/elastic/integrations/pull/21809) for a historical change to CVE record fingerprinting. |
| [Elastic Detection Rules](https://github.com/elastic/detection-rules) | N12, N13, N14, N17 | Rule identity, revision, linked advisories, release metadata and corrections. |
| [Microsoft Sentinel content](https://github.com/Azure/Azure-Sentinel) | N12, N13, N14, N17 | Analytics template identifiers, version, references and release history. |
| [Splunk Security Content](https://github.com/splunk/security_content) | N12, N13, N14, N17 | Detection metadata, version, references and publication history. |
| [Sigma](https://github.com/SigmaHQ/sigma) | N13, N14, N17 | Stable rule identifiers, dates, status and references across versions. |
| [Grype](https://github.com/anchore/grype), [Trivy](https://github.com/aquasecurity/trivy), [OSV Scanner](https://github.com/google/osv-scanner) | N09, N10, N16 | Database and scanner versions, matching behavior in isolated fixtures, correction and recheck. |

These are proposed additions to the source inventory, not new active adapters. Start with public, versioned metadata. Reuse the fixed request boundaries, native source journal and existing validation; keep the repository's existing [third-party notices](../backend/THIRD_PARTY.md) up to date. Detection-rule bodies and production deployments do not need to be collected for this metadata research.

## How the research fits together

- **Discovery:** find new and changed security information at the beginning of the chain and in any later function where a correction, new signal or question appears.
- **Signal Trace:** follow a particular fact, for example an affected-version boundary or a changed deadline, across dated representations and relevant functions.
- **Agent Trace:** follow how people, programs and agents take the information into their own records, tasks and work.

A run can start anywhere in the chain. Questions from a later function can send research back to an earlier one. The objective is to recognise meaningful information changes early enough to investigate them before they reach subsequent users.

## Next development priorities

1. Broaden first-party discovery, starting with vendor bulletins that can precede CVE publication. Compare the first SIL observation with subsequent NCSC publication prospectively.
2. Connect publication and distribution to scanners and detection publishers, comparing several implementations of each function rather than selecting one company.
3. Link scanner matching, public decisions and release metadata to the same information item across versions.
4. Revisit corrected records and downstream alerts, then extend verification and feedback through bounded, authorised replay experiments.

The chain remains the common model across all three research functions. New routes belong to the SIL integration layer. The NGBSE kernel remains domain-independent.
