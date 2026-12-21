# The audit bundle of a result (JSON)

**Export → JSON (.json)** on a result gives one file with the complete, unredacted result: the same finding and the same evidence numbers as the screen and the Markdown report. The file opens read-only through **Recent investigations → Open a report (JSON)**; no source is requested again.

Invented examples (every value is made up): [`example-report.json`](./example-report.json) and the matching Markdown report [`example-report.md`](./example-report.md).

| Key | Content |
| --- | --- |
| `schema` | Version of this file: `sil-explorer/report/v2`. Files with `v1` still open. |
| `engine` | Research engine (`name`, `repository`, `commit`) and the rule version of the finding (`rules`). |
| `status`, `outcome`, `checked_at` | `final` or `interim`, the run outcome (`completed`, `partial`, ...) and the moment of the check. |
| `title`, `scope` | The vulnerability name or query, and the query as it was understood: `identifiers`, `keywords`, `fields`, `publishers` (in the order asked), `directed`, `window_days`, `records`, `examined_records`, `matched`. |
| `conclusion` | Three separate outcomes: `outcome` (the value asked about), `relation` (evidence for the source relation, with `relation_url`) and `sentence` with `limit`. `loss` is `not_claimed`, `normal_delay` or `candidate`; never "proven". `trails` names the claims that carry the answer. |
| `key_facts[]` | Severity, exploitation, due date, status and so on: `label`, `value`, `source`, `url`, `sources_agree`. |
| `publication_timeline[]` | When each source first published, in order of time. Order only; not a propagation path. |
| `affected_versions[]` | Per source and product: `affected_range`, `fixed_in`, `version_date`. |
| `claims[]` | One claim per comparison: `statement`, `result`, `terminology_only`, `relation`, `analysis` and per `values[]` the source, `role_label`, value, `published_at`, `version_at`, `retrieved_at`, `url` and the evidence number `evidence` (for example `E3`). `in_query` says whether the claim is inside the query. |
| `evidence[]` | Evidence items with fixed `number`, `source_url`, `locator`, `fixed_commit` (the source's commit, or `null` when the source has none), `sha256`, `version_at`, `retrieved_at` and `fragment`. |
| `coverage[]` | Per source: `examined`, `partly`, `not_examined` or `not_found`, with `detail`. |
| `source_calls[]`, `counts` | Per host: responses retrieved and failures by status; totals of requests, recorded values and comparisons. |
| `limitations[]`, `open_questions[]` | The limitation of the answer, what was not established and what the sources left open. |
| `finding` | The checked finding itself (`sil-explorer/finding/v2`); every other key is derived from it. |

The file holds no query text, prompts, keys or logs. An arrow (`relation.directed: true`) appears only for a hand-over that passed validation.
