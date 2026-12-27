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

## Agent Discovery

The existing question-driven workflow is labeled **Signal Trace**. **Agent Discovery** (route `/inquiry`, schema `sil-explorer/inquiry/v1`) opens a 12-hour or 3-, 7- or 30-day native NGBSE research run, using the existing pipeline, native gap and seed planning, and the same journal/capture validator. An inquiry is not a finding. No archived dossier case, model call, popularity score or new upstream lineage claim is used.

- A single run shares 180 requests and a 360-second native runtime budget. No new transport request starts after the deadline; an in-flight browser request and final verification can finish before the 480-second browser watchdog. A cancellation or interruption never delivers a final verified report.
- The first round includes native public discovery routes, the bounded recent KEV feed and an NVD modification sample. Exact dated EPSS and KEV checks are scheduled for selected observed CVEs, not a population-wide EPSS sweep. Newly listed KEV, NVD updates, EPSS increases with a recorded non-listing, and exact public metadata matches are leads, not evidence of exploitation or a missing listing. CISA ICS and all additional publisher adapters remain available within the native budget.
- Inquiries use verified ledger gap IDs, seed candidate IDs, evidence references, actual review alternatives and applicable chain functions. Unavailable sources produce access questions, not negative factual claims. No invented chain position. Native evidence not linked to an exported comparison is retained where its capture and provenance validate.
- At most 30 candidates are drafted (10 shown initially); every remaining known candidate retains its ID, subject, question and origin in the deferred list. Native deferred tasks and listing sample limitations are also included. The scope is not exhaustive.
- The inquiry digest covers its entire engine-generated report. Original comparison and evidence digests stay separate. The five existing SIL labels remain visible; only temporal, semantic and instruction loss are loss forms; representation divergence and delivery gap are related phenomena. A loss is not established by an inquiry.
- IndexedDB records repeated hypotheses by stable topic and evidence identity, not merely CVE. A changed field/version/basis can open a separate inquiry. Review history retains open, unconfirmed, deferred, confirmed and refuted outcomes; a confirmed/refuted reviewer decision requires a separately verified same-subject research result and a note. These decisions are not native loss claims. No silent expiration of the inquiry log; raw JSON includes its research findings and review history. Storage is local to the device.

### Rules for AI agents

`backend/sil_explorer/agent_docs.py` reads fifteen fixed public pages of eight publishers: OpenAI (Agents SDK), Anthropic (Claude Code changelog), Google (Gemini CLI), xAI (Grok Build), Microsoft (Entra), GitHub (Copilot), Mistral (Vibe) and the MCP specification. At most two pages per publisher.

- **Division of work.** NGBSE is unchanged. The adapter records the version before the window and the newest one as dated observations; NGBSE's own `temporal_change` rule opens the gap. The adapter only phrases the question.
- **Grain.** One sentence is one statement, kept under one of five subjects: stopping or blocking, existing access, default setting, approval, scope or exception. Markup, line wrapping and code do not count as a change.
- **Metadata.** A date and an AI-use mark that the page itself states are shown with the change. Invisible characters that appear in a later version give a separate question. Origin is never guessed from writing style.
- **SIL.** A sentence that left the page is an instruction-loss candidate, unless the same sentence is on another page read in the run. Changed rule words are a semantic-loss candidate. A new sentence is not loss. No loss is ever established by this route.
- **The publisher's own account.** The commit messages of the same period are recorded and shown with each question, because a new option can look like a changed rule ([reviewed example](findings/2026-12-22-openai-input-guardrails.md)).
- **Not covered.** The help centers of OpenAI, Anthropic and Google (for example for ChatGPT dots, Claude in Chrome and Gemini in Chrome) and Microsoft's Power Platform pages have no public version history that this app can read. Changes there are not found, and that is not evidence that nothing changed.

### Newest CVE identifiers

The start page lists the identifiers from the CVE Program's own update list (`cves/delta.json`), through the fixed route `/api/newest`. They are suggestions, not findings. An Agent Discovery run reads the same list and follows two new identifiers to the CVE Program, NVD, GitHub and OSV.dev; the others are named as not examined. That another source does not have a new identifier yet is normal, and is not called a delay or a loss.

### Origin of a file

**Check where a file came from** on the Agent Discovery page reads Content Credentials (C2PA) with the reference SDK `@contentauth/c2pa-web`, in the browser; the file is not uploaded. It shows the software, model, time, signer and whether the maker recorded every step. The signer is not matched with a trust list. Author metadata is shown apart, because nobody signs it.

### Report for an AI assistant

**Export → For your AI assistant (.md)** puts a fixed guide (SIL, NGBSE evidence rules, Blindspot check, first questions to the person) before the unchanged Markdown report. The JSON audit export holds no instructions.

### Golden nuggets

The definition, the reference case and the chain as yardstick stand in [golden-nugget.md](golden-nugget.md). `chain.py` follows each changed fact over its stations; `gold.py` looks at the finished chains.

- Nothing hunts for nuggets. The research follows gaps as before, every finding stays in the report, and `gold.py` looks afterwards at what stands out. A test compares the requests with and without it.
- Every followed fact stands in the report with its stations. One that holds no nugget names the condition it misses. Finding none is a normal outcome and is said plainly. There is no score.
- A failed or missing counter-check is not read as "nobody knows".
- A nugget keeps its trail of journal IDs, its stations with date and hash, another explanation and a next step. Loss, harm and effect are never part of it.
- `validate.py` reads all of it again from the journal and the captures; the builder cannot plant one.

### News: somebody did what the record said, and is still affected

`backend/sil_explorer/fixes.py` and `early.py` tell five kinds of news. It stands above everything else, with what happened, why it matters, who says so, who is still behind and what to do.

| Kind | What it means |
|---|---|
| `withdrawn` | A version that the record named as the fix is counted as affected now |
| `incomplete` | A later record says that the fix of an earlier one was not enough, came back or brought a new problem |
| `now_affected` | A product that the record called not affected is called affected now |
| `attacked` | The record, its severity code, Microsoft's own guide or another list says that it is used in attacks. CISA's list stands next to it: it confirms, or it does not have it |
| `fresh` | A critical vulnerability that needs no account and no click, of a maker or in a product that stands on CISA's list already |

- **Nuggets on its own.** The page Nuggets asks only the questions that can hold news: about 85 requests over three days, or fewer than 10 for one CVE. What is used in attacks or has just been published is shown while the rest is still read. It uses the same code as Discovery and reads fewer commits (10 instead of 16), so Discovery can find a correction that Nuggets leaves out. NVD allows five requests in thirty seconds without a key; a second check right after the first waits for that.
- **Nuggets follows its news (27 December 2026).** After the first news it asks the planned checks at NVD and GitHub, looks back at corrections of the four days before, and asks the scanner data and the counter-checks. Replayed on public records at three moments (25, 26 and 27 December): 165, 155 and 126 requests, no earlier item lost, and one, one and two golden nuggets where there were none. One CVE costs 10 to 15 requests. In the browser with local copies of the sources the first news stood there after 2 to 9 seconds and the whole check took about 2 minutes, of which more than a minute is waiting for the pace that NVD asks.
- **Where to look (Discovery).** NVD's change log says for which records the author changed the affected versions. The commits in the CVE list that hold them are read so that every author gets a turn. One exact NVD search asks for "incomplete fix" in the window.
- **Where to look (Signal Trace).** One exact NVD search for the identifier: does a later record speak about its fix? It works for any age of record.
- **What decides.** Only the CVE records. Versions are read by the rules of the CVE Record Format and in GitHub's notation (`>= 1.0, < 1.5`). What cannot be compared gives no claim, and what was put right again is no news. `validate.py` builds every row again from the captures.
- **Levels.** *Confirmed*: a second place says so, or the version lists of both records prove the words of one. *High alert*: confirmed, and rated high or critical or known to be used in attacks. *Early*: the publisher itself says so and the usual lists do not confirm it. *One source so far*: the rest. A second place is not always an independent party; the page names it.
- **Who and how severe.** Who published a record comes from the CVE Program's own list (`publishers.py`, generated from github.com/CVEProject/cve-website), with whether it makes the product. The scale shows the CVSS level that the record gives; what an attacker can do is read from its vector. Neither says how likely an attack on the reader is.
- **How large, and commercial or not.** The CVE Program's list does not say. `organisations.py` gives kind and size for the publishers and makers that stand in the news most, written by hand, each with its year and source; the card links to it. For the others the official name can still say "a commercial company" (Inc., GmbH) or "a public body". Without either the card says nothing about it.
- **What the product is.** `what.py` takes the explanation from the record itself ("X is a tool for ...", "plugin for WordPress"), from endoflife.date and Homebrew (`products.py`, generated), or from the words that the project uses for itself on GitHub, with how many people starred it. A name alone is no proof: the maker or the home page has to fit as well. When nothing fits, the card says whose product it is and that no open list explains it. GitHub is asked once per step, for eight projects at most. A few terms, such as "software forge", get one sentence of our own.
- **Careful stays careful.** "May have been exploited" gives "May already be used in attacks". A denial or a condition gives nothing.
- **Other lists of attacks.** CIRCL in Luxembourg passes on several lists. Shadowserver sees attempts on its own decoy systems and counts as a second voice; Previdian gathers public reports, which can repeat the record, and does not. An item that only stands there says so. Shadowserver and Previdian publish no licence for their data, so the app names an entry with its link and keeps no copy of the lists.
- **How well known it is.** For the first four items CIRCL gives the number of public posts and pages that named the record. The app asks for the number only: no post and no writer comes along.
- **Order.** Used in attacks according to the record or CISA, high alert, rating, newest. No score of our own.

Measured on 25 December 2026 on the whole public CVE list (453,993 records):

| Question | Result |
|---|---|
| Product explained, 48 news items of 16 days | 24: 20 from endoflife.date, 2 from Homebrew, 2 from the project itself. Of the other 24 the card says at most whose product it is; most are commercial software of large makers |
| Product explained, 498 news items about incomplete fixes | 438 or 88 %: 145 from the record, 140 from endoflife.date, 130 from the project itself, 23 from Homebrew |
| Size of the publisher known, the same 48 and 498 items | 31 and 346 |
| Records of 2026 that say an earlier fix was not enough | 498 pairs, 268 proven by the versions of both records |
| Earlier records that name their successor | 2 of 498 |
| Reading a random sample of 45 pairs | 45 were about a fix that fell short, came back or caused harm; one had the wrong label, corrected since |
| Withdrawn or newly affected, in 18 days | 26 of 24,846 changed records |
| Found within 16 reads, windows of 3 days | about 65 % (50 of 77 over overlapping windows). The first version of this check found none |

The reading order was chosen on these same 18 days, so the last figure can be lower on other days. A sample read by its maker is no independent check.

- **Limits.** Per run at most 16 requests for commits, 8 corrected records and 10 pairs. NVD's text search misses what stands only in a title (155 of 554 in the first count). Whether the app is early is measured by `docs/early-protocol.md`, with what it misses. A run that shows no news says nothing about what exists. It does not find zero-days, and it does not say that somebody was attacked.

### Unusual text

`backend/sil_explorer/nuggets.py` reads the free text of the captured files (GitHub issues, advisories, CVE and NVD descriptions, the watched agent pages) and looks for text that nobody asked for: a key, a pasted chat or list of phone numbers, text aimed at an AI model, a command that downloads and runs code, invisible characters, encoded text, active code. The field names keep their old name, `nuggets`, so saved reports stay readable.

- **Order of the questions.** Are we the only ones who noticed? Why does it matter? What would make it harmless? What to do next.
- **Every find is reported with its passage.** A weak or probably harmless find gets that status with the reason, and stays. Invisible characters are written as their code, such as `[U+200B]`.
- **To check, not confirmed yet.** A possible key, a private conversation, orders to an AI model and a download-and-run command stand at the top of the page and first in every export, with their status, unless that status is "probably harmless".
- **Documentation of AI products.** Such pages describe tags, commands and prompts themselves, so those finds are probably harmless there. A key or a private chat on such a page still raises the alert. A command that such a page publishes is also probably harmless where someone repeats it word for word; another command, or text for an AI model in someone else's issue, still raises the alert.
- **Ordinary addresses.** An e-mail address that is probably harmless, such as noreply@ or a contact in an advisory, is only counted.
- **Encoded text.** Lines that belong together are one find. What Base64 holds is read as data, never run.
- **Large public lists.** Of the Metasploit and Exploit-DB lists only the entries that name a checked record are read. The scan names both lists as not read in full.
- **Attention from others.** At most three exact searches in public GitHub issues per run; each find says why it was or was not searched. The text is searched as it was found.
- **Limits.** Found by form, never tried, run or opened. Attachments and comments under an issue are not retrieved. A passage over 20,000 characters shows its start and its full length.

### Possible origin of a new reference

When a GitHub advisory gained a reference, the engine reads the CVE record up to that date. If the CVE record gained the same address first, the comparison carries an `origin`: record, date, who added it and the commit. `backend/sil_explorer/origin.py` checks it against both captured versions. It is a possible origin; that the advisory took the reference from there is not proven. At most two advisories per run, and none when the question is about one field.

## Agent Trace

**Agent Trace** (route `/agent-trace`, schema `sil-explorer/agent-trace/v1`) is a separate part of Agent Discovery. It follows one policy decision through four steps: policy change, start or handover, control, action. It does not look for access that an agent still has.

- **Two entrances, one timeline.** A page from the fixed list in `agent_docs.py` gives `documented` steps. A log that the visitor supplies gives `observed` steps. A step without either is `not_established`. The screen and both exports use the same three words.
- **Evidence.** Every value is an observation in an NGBSE journal with source, time, SHA-256 of the file and entry number. What a step should state is registered as an expectation of type `observability`; the unmodified gap detector finds which one is not met. The integration layer only phrases the question. The single exception is an action through a source that was blocked before: that question rests on two recorded lines and has no gap ID.
- **A missing line is not a missing event.** It gives a question with a next step, never a statement that something did not happen. A blocked source and an active agent are shown apart, because both can be true.
- **A question arises only** when the scope of a block, the control or the origin of an action is not visible in the next step. It is not a finding and does not establish loss.
- **Privacy.** The log is read in the browser. It is not stored, not sent and not searched for. Only the chosen public page is requested. An export holds the lines as they are.
- **Limits.** JSON, JSON Lines or CSV, 2 MB, the first 500 entries; the report says how many were not read. Entries without a time or a recognised step are listed with the reason. When a log does not name the step, words in the action decide, and the trace shows which word.
- **Three kinds of stop.** Refusing new work, rejecting results and stopping running work are different. A stop that does not say which one it is gets that question.
- **Not established has a reason:** the log records such events and holds none, the log cannot show it (not observable), or that is not known.
- **EAIwork logs.** `worker-events.jsonl` is read as it is and its hash chain is checked first. EAIwork refuses a start before it writes, so a refusal is not observable in that log. An intact chain does not show whether later lines were cut off.
- **Short logs.** The original file stays the evidence. The compact CSV names each field once and holds one line per placed step; Agent Trace reads it again with the same steps. The Markdown describes each source once and says what it shortens; the JSON holds everything.
- Two built-in examples: an invented one, and a log written by the real EAIwork code with an invented task. Both are marked on the screen and in the export.
- **Sources.** The visitor can follow one page, one publisher or all 15 pages that Agent Discovery reads. Vulnerability sources are not in this list: Signal Trace follows those. Each page is read in its newest version and the version before its last change, so the trace can state which recognised rules are new, gone or changed.
- **Coverage.** Per publisher the trace counts the recognised sentences for each of the four steps. Zero means not recognised, not absent, and becomes a question for that publisher.
- **One engine at a time.** A trace waits for a running search and starts when it ends. A second engine can use more memory than a phone allows.
- **Kept while the tab is open.** The trace lives in memory outside the page, so another page can be opened. It is never written to the device. A strip under the menu shows on every page what is running.
- **A public repository.** `agent_repo.py` reads ten usual places for rules, the pull requests that changed in the last 30 days (20 looked at, 8 followed), their commits, reviews and finished checks, and the commits on the main branch. Work counts as that of an agent only when an account, a commit or the pull request says so; the step shows which words. A branch name alone is not enough. Of the visitor's address only owner and name are used.
- **What it asks.** Which version of the rules an agent followed when they changed during its work, who decided on a rule that an agent changed itself, who reviewed and what was tested before a merge, and whether a failed check was known. A merge shows an account, not that someone read the change. When the settings of Claude Code leave its name out of commits, the trace asks how such work can be recognised.
- **Only public.** The GitHub connection can also see the private repositories of the owner. `github-read.ts` first asks GitHub whether a repository is public, keeps that answer for five minutes, and otherwise returns nothing. `github-route.test.ts` holds this.

## Home page and claims

`/` is the home page; Signal Trace lives at `/trace`, and an old address with a query is sent on. Each claim on the home page names what it rests on and where to check it, next to a list of what is not claimed. The journal claim is limited to what holds: a changed line breaks the chain during the check, the journal is deleted afterwards, and the report keeps one SHA-256 over comparisons and evidence.

## Ask your results

The Vault has one question field over every kept result and the open Agent Trace (`sil.ask.ts`). It returns passages as they are, with their source and result; it writes no text and uses no AI model. The ranking follows the RAG EAT Starter Kit: BM25 and TF-IDF, the same passage once, from the newest result. It stays silent when a passage does not hold most of the words of the question, and always when a CVE or GHSA number is not there. The words that no result holds are named. Everything happens on the device. Suggested questions come from the five newest results and are only offered when a passage holds all their words.
