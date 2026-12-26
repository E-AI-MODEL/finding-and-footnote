# The audit bundle of a result (JSON)

**Export → JSON (.json)** on a result gives one file with the validated audit result (including explicit omissions, if any): the same finding and the same evidence numbers as the screen and the Markdown report. The file opens read-only through **Evidence Vault → Open a report (JSON)**; no source is requested again.

Invented examples (every value is made up): [`example-report.json`](./example-report.json) and the matching Markdown report [`example-report.md`](./example-report.md).

| Key | Content |
| --- | --- |
| `schema` | Version of this file: `sil-explorer/report/v3`. Files with `v1` and `v2` still open without invented audit completeness. |
| `engine` | Research engine (`name`, `repository`, `commit`) and the rule version of the finding (`rules`). |
| `status`, `outcome`, `checked_at` | `final` or `interim`, the run outcome (`completed`, `partial`, ...) and the moment of the check. |
| `title`, `scope` | The vulnerability name or query, and the query as it was understood: `identifiers`, `keywords`, `fields`, `publishers` (in the order asked), `directed`, `window_days` (with `window_hours` when the period is shorter than a day), `records`, `examined_records`, `matched`. |
| `conclusion` | Three separate outcomes: `outcome` (the value asked about), `relation` (evidence for the source relation, with `relation_url`) and `sentence` with `limit`. `loss` is `not_claimed`, `normal_delay` or `candidate`; never "proven". `trails` names the claims that carry the answer. |
| `key_facts[]` | Severity, exploitation, due date, status and so on: `label`, `value`, `source`, `url`, `sources_agree`. |
| `publication_timeline[]` | When each source first published, in order of time. Order only; not a propagation path. |
| `affected_versions[]` | Per source and product: `affected_range`, `fixed_in`, `version_date`. |
| `claims[]` | One claim per comparison: `statement`, `result`, `terminology_only`, `relation`, `analysis` and per `values[]` the source, `role_label`, value, `published_at`, `version_at`, `retrieved_at`, `url` and the evidence number `evidence` (for example `E3`). `in_query` says whether the claim is inside the query. |
| `evidence[]` | Evidence items with fixed `number`, `source_url`, `locator`, `fixed_commit` (the source's commit, or `null` when the source has none), `sha256`, `version_at`, `retrieved_at` and `fragment`. |
| `coverage[]` | Per source: `examined`, `partly`, `not_examined` or `not_found`, with `detail`. |
| `source_calls[]`, `counts` | Per host: responses retrieved and failures by status; totals of requests, recorded values and comparisons. |
| `limitations[]`, `open_questions[]` | The limitation of the answer, what was not established and what the sources left open. |
| `integrity` | Completeness of validated comparisons; generated, validated, rejected, retained, evidence count, omitted IDs/reason, safety limit, unavailable full values, audit SHA-256 and verification states. |
| `review` | Native Blindspot self-review, alternatives, counter-checks, limits, gatekeeper decision summaries and follow-up questions. |
| `external_sources` | Additional publisher checks with exact record and source panels; no inferred hand-over. |
| `finding` | The checked finding itself (`sil-explorer/finding/v3`); every other key is derived from it. |

The file holds no query text, prompts, keys or logs. An arrow (`relation.directed: true`) appears only for a hand-over that passed validation.

## Audit data and display data

`evidence[].value_full` is the complete extracted, ledger-compatible value recovered from the identified capture. `value_display` is bounded to 4,000 characters; control characters are normalized for display. `value_sha256` hashes the UTF-8 bytes of the full value, not the capture bytes. `value_len` counts Unicode code points. `truncated_for_display` indicates display text differs from the full value. `recovery: "unavailable"` and null full-value fields mean the value could not be recovered; the ledger value/digest remains recorded. A claim's display value has an `evidence_ref` to its audit item, avoiding a separate full-value copy for each panel.

`integrity.complete` reflects whether any validated comparison was omitted. It does not assert source coverage, independent authenticity, full-value recovery or a verified operational consequence. `generated = validated + rejected`; `validated = retained + omitted_by_safety_limit`. The default limit is 80; the hosted integration accepts `SIL_MAX_COMPARISONS` from 1 to 2048. The validator input bound is 2048 candidates; exceeding it fails validation explicitly. Evidence for omitted validated comparisons remains in the audit. Valid partial reports can be exported; inconsistent reports cannot.

`sha256_audit` hashes UTF-8 Python canonical compact ASCII JSON of the retained comparisons and all validated evidence: keys sorted, separators comma and colon, ensure_ascii true. V3 browser exports and imports recompute this and every available full-value digest. This is a consistency check, not a digital signature. Final verification records actual native journal replay/head, capture hash, revision recomputation and report reproduction; interim results use null check values and pending status.

Each comparison carries `sil_classification`: observation, suspected type, established flag, evidence strength and optional CVSS base comparison. An ordinary revision is not loss. A documented, persisted temporal difference can establish loss of currency at the representation level; it does not prove an operational consequence. CVSS 3.x compares version-matched base metrics only; v4 and different versions are not treated as equal base assessments.

The Markdown report is a readable representation. It can contain shortened values; the JSON audit is authoritative. The raw page exports for Home, Results and Archive are page snapshots, not live research reports. Historical archive exports identify their origin.

### Agent Discovery

A final finding with `scope.mode: "inquiry"` contains `inquiry` (`sil-explorer/inquiry/v1`). Its SHA-256 covers the entire inquiry object excluding its own `sha256` member, with the same canonical JSON encoding used for audit data. The report lists drafted inquiries, deferred candidates, native deferred tasks, request budget and stop reason. Each inquiry refers to native gap/seed or review provenance and any matching exported evidence; an unresolved journal basis is not a loss claim. `loss_form` and `related_phenomenon` are separate from `evidence_status_now`, and `loss_claimed` is false. On the existing comparison classification the compatibility label `suspected_loss_type` is retained; new `loss_form` and `related_phenomenon` fields define the methodological distinction. Older v3 reports without these two fields remain readable without rewriting their audit digest.

`integrity.sha256_audit` covers the comparisons and their evidence. `integrity.sha256_outcome` binds everything derived from them (answer, chains, golden nuggets, questions, review) to that evidence and to `integrity.engine_commit`. Neither is a signature, and neither says that a conclusion is right. Files from before 25 December 2026 have no outcome digest; they still open, and the app says that it was not recorded.

`publications` tells how many records were new in the CVE list, how many were read, and which publications were looked at further. The order of looking is a choice within a small budget, not a claim about urgency.

There are two raw exports. **Keep the evidence** holds one result (`sil-explorer/report/v3`). **Export all runs and questions**, on the Discovery page, holds everything on the device (`sil-explorer/inquiry-log/v1`): the complete verified findings, deduplicated questions, and append-only local reviewer status history, with a list of the runs and `sha256_log` over the whole. Human review notes are not an engine assertion or independent verification certificate.

The Agent Discovery page allows up to 120 seconds for its Python runtime to start, then up to 480 seconds for the run and result handling. The research budget is 360 seconds; reports made before this change hold 240 and stay readable. While a run is going, its status carries an optional `live` object with the source being read, the time limit and a preview of what was found. It is taken from recorded values, is not yet checked and is not part of the finding. An interim report only projects comparisons already produced; it does not rerun them or alter the active journal. A failed preview cannot turn an otherwise valid run into a failure. A timeout is not a verified final result.

The **Agent or platform** field filters text in saved inquiry cards on the current device. It does not change the research plan, contact a source, verify agent activity or filter the exported inquiry log.

### Golden nuggets and possible origins

Three optional parts were added to `sil-explorer/finding/v3`. Older reports stay readable.

- `chains`: each fact that changed, followed over the 17 functions. `stations` holds function, publisher, state, value, date, address, observation and SHA-256; a station that was not read has state `not_seen`. `phenomena` names what the stations show. `missing` is the condition that keeps it from being a golden nugget, or `null`. Only a finished run has it.
- `gold`: golden nuggets as defined in [golden-nugget.md](golden-nugget.md). Each points to its `chain` and holds `kind`, `known` (the counter-check), `otherwise` (another explanation) and `trail` (journal IDs from gap to counter-check). Absent when there are none.
- `origin` on a comparison of new references: the CVE record version that gained the same reference first. In the exported claims it is `possible_origin`. Not a proven transfer.

`nuggets` and `nugget_scan` hold unusual text. The app calls it that; the field names did not change.

### Questions that travelled along

`carried` is an optional part of `sil-explorer/finding/v3`, present when a run took questions of an earlier Discovery along. `from_run` is that Discovery, `readable` is false when its files could not be read (the run then started without them), `total`, `waiting`, `no_step` (no source is known that could answer) and `expired` count the questions. `asked` holds each question that was put again: `step` (where it looked), `outcome` (`read`, `nothing` or `not_reached`) and, when the CVE record gained the same reference earlier, `found` and `url`. `read` means that the source gave a page, not that the question is answered. Expired means three runs without a sign of its subject; that rule and the choice of steps are the engine's.

### What a report no longer leaves out

- Every step between the versions that were read is a comparison of kind `revision`, not only the newest one. A value that changed and went back shows both steps. The validator checks an older step against the journal: two versions that follow each other, with the recorded values.
- Two CVSS vectors of different versions are a `plain` comparison with result `not_directly_comparable`. They never count as a difference.
- `open_questions` names every field, `scope.examined_records` holds every record that was asked for, compared or read (at most 2048), and `not_established` or the inquiry's `deferred_tasks` gives the recorded reason for each step that was not followed.
- A new sentence on an agent page that does not name a form of control is an inquiry with origin `agent_statement_added`, read last.
- `fixes` holds the news: `kind` (`withdrawn`, `incomplete`, `now_affected`, `attacked`, `fresh`), `level` (`alert`, `early`, `confirmed`, `single`), `records` (every record of the item), `who` (who published it) `trail` (the drawing: which record says what), `what` (what the product is, or null), `heard` (how often it was named in public, or null), `names` (what the records call the software, at most 24) `use` (a short name for it, or null), `affected` (what each record says about versions, per product, in the order of the record; `clear` is false when a range cannot be compared, `fixed` is the first good version behind a range), and `about` (the sources of `what` and `who`); these are absent in older files, the sentences `title`, `happened`, `impact`, `said` and `do`, the `rating`, `exploited` (CISA, of this record or the earlier one; null when not read), one or two `steps`, and `confirmed` and `behind`, each with URL and file hash. `file` is the address that was read, where the URL opens another page for a reader (CISA's list); null or absent otherwise. `validate.py` builds it from the captures.
- `stories` holds what changed in what a record says. `records` names every record of a story: records of one product that changed in the same way within 15 minutes are told once, with a line for each. Absent in files from before 26 December 2026.
- `nugget_secret` also covers passwords and JWTs, `nugget_personal` also Dutch mobile numbers and Telegram exports. `nugget_email` is an e-mail address inside a text. An address that is probably harmless is only counted, in `nugget_scan.ordinary`. Of the Metasploit and Exploit-DB lists only the entries of the checked records are read, and `nugget_scan.not_read` says so. It gives no high alert and is not searched for.

Older reports stay readable.

### The summary above a result

A result page and the Markdown report open with the same summary: a headline, what was found, what is uncertain and what someone can do. `src/lib/sil.brief.ts` puts it together from the checked finding by fixed rules. No model writes it, and it is not part of the JSON bundle, because it adds nothing that the finding does not hold. The recorded conclusion follows directly below it in the Markdown report, unchanged.

Markdown lists equal values once, in the table. Review items that say exactly the same are taken together, with every record and review ID named. The JSON export keeps every comparison and review item in full.
