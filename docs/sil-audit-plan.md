# SIL Explorer audit and publisher extension

## Scope and implementation order

- Reproduce the original lodash export on the unchanged Explorer and pinned NGBSE commit.
- Remove the pre-validation comparison slice. Validate all candidates, apply the configurable safety limit after validation, retain the evidence of omitted validated comparisons, and report generated, rejected, validated, retained and omitted counts. Keep coverage and verification separate.
- Keep the ledger's original compact value, the recovered full extracted value, display text, full-value digest and recovery status. Recover digest-backed values only from matching captured bytes. The engine is authoritative.
- Expose the native Blindspot self-review, actual gatekeeper decision summaries and evidence-linked follow-up questions. Classify observed differences separately from a suspected SIL loss type and an established representation-level currency loss. Do not equate different CVSS versions or metrics.
- Version the Python/TypeScript finding and report contracts to v3; read v1/v2 as historical records without invented completeness or verification. Validate structural consistency and canonical digest on v3 export/import.
- Show classifications, full values, verification and source checks in the existing UI. Include side-by-side comparisons once in each export. A raw page export appears at the bottom of Home, Results, Archive and Result pages.
- Add EUVD, Microsoft MSRC, Red Hat, Ubuntu, SUSE, Exploit-DB metadata, Metasploit metadata and CISA ICS/CSAF via the Explorer layer. No upstream change and no added lineage edges.
- Test deterministic cases at 14/15/40/41/54, explicit omission, 93 references, wrong CVE context, raw export, CVSS, adapters and fixed-path transport. Recheck lodash and the two requested CVEs. Verify the pinned manifest and test the production build.

## Source adapters and limits

| Source | Reviewed public route | Interpretation |
| --- | --- | --- |
| EUVD | `https://euvdservices.enisa.europa.eu/api/search?text=CVE-…&page=0&size=10` | Exact alias; one matching record. |
| Microsoft MSRC | `https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/CVE-…` | Exact Security Update Guide per-CVE response; vendor assessment and article references. Direct live response verified. |
| Red Hat | `https://access.redhat.com/hydra/rest/securitydata/cve/CVE-….json` | Exact record; vendor-specific affected releases, mitigation and statement. |
| Ubuntu | `https://ubuntu.com/security/cves/CVE-….json` | Exact record; Ubuntu security API is a work in progress. |
| SUSE | `https://ftp.suse.com/pub/projects/security/csaf-vex/YYYY/cve-….json` | Exact CVE in a VEX document. |
| Exploit-DB | `https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv` | Exact CVE code; publication dates and counts only. No exploit body fetched. |
| Metasploit | `https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json` | Exact CVE reference; matching record counts and disclosure dates only. Disclosure date is not module publication date. No module fetched. |
| CISA ICS | `https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/YYYY/icsa-….json` | Exact CVE in an advisory discovered from an existing CISA ICS advisory reference. Not an exhaustive catalog search. |

The default 6 MiB capture bound remains in place. Only the two explicit public metadata indexes have a 16 MiB ceiling. No redirects, arbitrary destinations, credentials or executable content. All captures use the native journal and verifier. Check at most three CVEs, remaining native budget only. Focused queries respect named sources. New sources are reported separately unless a comparable, exact CVE CVSS vector can be compared without claiming lineage. Calendar dates without a timezone are normalized at date precision, not treated as an exact publication time.

Sources: [EUVD](https://euvd.enisa.europa.eu/apidoc), [MSRC CVRF](https://github.com/microsoft/MSRC-Microsoft-Security-Updates-API/tree/main/docs), [Red Hat API](https://docs.redhat.com/en/documentation/red_hat_security_data_api/1.0/), [Ubuntu security API](https://ubuntu.com/security/cves/about), [SUSE CSAF](https://www.suse.com/support/security/csaf/), [CISA CSAF](https://github.com/cisagov/CSAF), [Metasploit metadata](https://github.com/rapid7/metasploit-framework/blob/master/db/modules_metadata_base.json), [Exploit-DB index](https://gitlab.com/exploit-database/exploitdb).

## Acceptance notes

On the original main commit `2dfdf00111be85fb9d4be5e82dd459319f541e3e`, a live CPython run using the browser transport reproduced **54 generated, 40 retained, 74 evidence**. The unchanged native journal and captured bytes were revalidated with the v3 validator: **54 generated and validated, 54 retained, 94 evidence**, with the original 93-item references list recovered in full (5,164 characters). No comparison rejected or omitted. Native journal/capture/revision/report checks passed.

This is a reproduction from the live public sources on 22 December 2026 UTC, not an assertion that the earlier uploaded file is byte-identical. The old file was not retrievable directly. Public responses and request budgets can change; reproducible fixtures cover the boundary separately.

The full adapter-enabled replay reused the original captured responses for the existing sources and made live calls to the added routes. All three resulting findings passed the native verifier and TypeScript JSON export/import and digest checks:

| Query | Validated / retained comparisons | Evidence |
| --- | ---: | ---: |
| lodash | 55 / 55 | 122 |
| CVE-2026-142748 | 18 / 18 | 47 |
| CVE-2026-136858 | 20 / 20 | 41 |

No omitted or rejected comparisons, no unavailable full values. The lodash reference list still has all 93 entries. EUVD, MSRC, Ubuntu, SUSE and Metasploit returned matching live records across these runs; Red Hat returned HTTP 403, Exploit-DB returned no matching records and no referenced CISA ICS advisory was found for these queries. Those states are explicit, not evidence of absence or loss. All eight parsers are exercised by deterministic tests. Final local suite: 59 Python tests, 91 TypeScript tests, three additional real-finding round-trips, TypeScript checking, lint and production build. The native engine pin and all 56 manifest hashes remain unchanged. Live deployed Lovable/Pyodide verification remains a post-merge check; the recorded live runs use CPython and the browser transport.
