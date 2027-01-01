import { z } from "zod";

// Strict mirror of the backend's public contract (API v1). Anything else is rejected.
const text = (max: number) => z.string().refine((value) => {
  // Python counts Unicode code points, not UTF-16 code units.
  let count = 0;
  for (const ch of value) {
    if (++count > max || ch < " " || ch === "\u007f") return false;
  }
  return true;
}, "Text exceeds the public contract");
const opt = (max: number) => text(max).nullable();

export const reportEngineSchema = z.object({ name: z.string().max(100), repository: z.string().max(600), commit: z.string().max(100), rules: z.string().max(100) });
export type ReportEngine = z.infer<typeof reportEngineSchema>;

export const panelSchema = z.strictObject({
  role: text(10),
  publisher: text(160),
  channel: text(40),
  record: text(40),
  value: text(4000),
  value_present: z.boolean(),
  published_at: opt(40),
  effective_at: opt(40),
  observed_at: opt(40),
  url: text(600),
  evidence_ref: opt(20),
});

export const silClassificationSchema = z.strictObject({
  observed_difference: z.boolean(),
  suspected_loss_type: z.enum(["temporal_loss", "semantic_loss", "instruction_loss", "representation_divergence", "delivery_gap"]).nullable(),
  loss_established: z.boolean(),
  loss_form: z.enum(["temporal_loss", "semantic_loss", "instruction_loss"]).nullable().optional(),
  related_phenomenon: z.enum(["representation_divergence", "delivery_gap"]).nullable().optional(),
  evidence_strength: z.literal("observed"),
  cvss_base_comparison: z.enum(["same_base", "different_base", "not_directly_comparable"]).nullable(),
}).superRefine((c, ctx) => {
  if ((c.loss_form && c.loss_form !== c.suspected_loss_type) || (c.related_phenomenon && c.related_phenomenon !== c.suspected_loss_type) || (c.loss_form && c.related_phenomenon) || (c.loss_established && c.suspected_loss_type !== "temporal_loss"))
    ctx.addIssue({code: "custom", message: "Loss form and related phenomenon must remain distinct"});
});
export const integritySchema = z.strictObject({
  complete: z.boolean(),
  generated: z.number().int().nonnegative(),
  validated: z.number().int().nonnegative(),
  rejected: z.number().int().nonnegative(),
  retained: z.number().int().nonnegative(),
  evidence_count: z.number().int().nonnegative(),
  omitted_by_safety_limit: z.number().int().nonnegative(),
  omitted_ids: z.array(text(20)).max(2048),
  omitted_reason: z.literal("safety_limit").nullable(),
  limit: z.number().int().min(1).max(2048),
  full_values_unavailable: z.number().int().nonnegative(),
  sha256_audit: z.string().regex(/^[0-9a-f]{64}$/),
  // Binds the conclusions to that evidence and to the engine that made them. Results kept from before this field existed have none.
  sha256_outcome: z.string().regex(/^[0-9a-f]{64}$/).optional(),
  engine_commit: z.string().regex(/^[0-9a-f]{40}$/).optional(),
  verification: z.strictObject({
    state: z.enum(["pending", "verified"]),
    journal_ok: z.boolean().nullable(),
    captures_ok: z.boolean().nullable(),
    revisions_recomputed: z.boolean().nullable(),
    report_reproduced: z.boolean().nullable(),
  }),
});
const trailStep = z.strictObject({ step: z.enum(["gap", "seed", "question", "blindspot", "counter_check"]), id: text(100), status: text(40), text: text(600) });
const openQuestionSchema = z.strictObject({ text: text(4000), record: text(40), subject: z.enum(["deadline", "instruction", "versions", "severity", "status"]).nullable() });
export const reviewSchema = z.strictObject({
  state: z.enum(["completed", "pending"]),
  blindspots: z.array(z.strictObject({
    id: text(80), record: text(40), level: text(100), self_review: z.literal(true), independent_validation: z.literal(false),
    level_reasons: z.array(text(600)).max(20), alternative_explanations: z.array(text(600)).max(20),
    counter_checks: z.array(text(600)).max(20), evidence_limits: z.array(text(600)).max(20), chain_functions: z.array(text(600)).max(20),
  })).max(2048),
  follow_up_tasks: z.array(openQuestionSchema).max(256),
  gatekeeper: z.array(z.strictObject({ round: z.number().int(), gap_type: text(60), decision: text(200), gaps: z.number().int(), tasks: z.number().int() })).max(2048),
});
export const externalSourceSchema = z.strictObject({
  channel: text(40), publisher: text(160), record: text(40), status: text(30), detail: text(200),
  panels: z.array(panelSchema).max(12),
});

export const comparisonSchema = z.strictObject({
  id: text(20),
  kind: z.enum(["revision", "lineage", "plain", "mention", "side_by_side"]),
  result: z.enum([
    "changed",
    "equal",
    "different",
    "earlier_value_shown",
    "new_value_shown",
    "both_values_shown",
    "value_not_found",
    "not_directly_comparable",
  ]),
  field: text(60),
  field_label: text(80),
  record: text(40),
  relevant: z.boolean(),
  relation: z.strictObject({
    type: z.enum(["same_record", "documented_lineage", "compared"]),
    directed: z.boolean(),
    label: text(120),
    documentation: opt(300),
    edge: opt(8),
  }),
  panels: z.array(panelSchema).min(2).max(8),
  timing: opt(300),
  freshness: opt(120),
  notes: z.array(text(400)).max(6),
  analysis: z
    .object({
      shared_versions: z.array(text(60)).max(40).optional(),
      complete: z.boolean().optional(),
      only_in: z
        .array(z.object({ role: text(10), versions: z.array(text(60)).max(40) }))
        .max(8)
        .optional(),
      old_value: text(60).optional(),
      new_value: text(60).optional(),
      issue_state: opt(20).optional(),
      created_before_revision: z.boolean().optional(),
      timing: text(40).optional(),
    })
    .nullable(),
  // What this comparison shows, in one sentence. Results kept from before this field existed have none.
  statement: text(500).default(""),
  // The dated CVE record version that gained the same reference before the advisory did. A possible origin, not a proven one.
  origin: z.strictObject({ record: text(40), added: z.array(text(600)).min(1).max(20), containers: z.array(text(80)).max(8), previous_version_at: text(40),
    version_at: text(40), url: text(600), captures: z.array(z.string().regex(/^[0-9a-f]{64}$/)).length(2) }).optional(),
  sil_classification: silClassificationSchema.optional(),
});

export const conclusionSchema = z.strictObject({
  outcome: z.enum(["same_value", "other_value", "changed", "value_not_found", "not_established"]),
  relation: z.enum(["documented", "documented_reverse", "same_record", "observed_only", "not_established"]),
  loss: z.enum(["not_claimed", "normal_delay", "candidate"]),
  sentence: text(500),
  limit: text(900),
  relation_text: text(300),
  relation_url: opt(300),
  reach: text(300),
  trails: z.array(text(20)).max(3),
});

export const coverageSchema = z.strictObject({
  publisher: text(40),
  state: z.enum(["examined", "partly", "not_examined", "not_found"]),
  versions: z.number().int(),
  detail: text(200),
});

export const evidenceSchema = z.strictObject({
  ref: text(20),
  observation: text(40),
  publisher: text(160),
  record: text(160),
  field: text(160),
  field_label: text(160),
  recorded_value: z.string().max(840),
  version_at: opt(40),
  source_url: text(600),
  locator: text(900),
  sha256: opt(64),
  retrieved_at: opt(40),
  commit: opt(40),
  fragment: opt(420),
  value_full: z.string().max(24_000_000).nullable().optional(),
  value_display: text(4000).optional(),
  value_sha256: z.string().regex(/^[0-9a-f]{64}$/).nullable().optional(),
  value_len: z.number().int().nonnegative().nullable().optional(),
  truncated_for_display: z.boolean().optional(),
  recovery: z.enum(["complete", "unavailable"]).optional(),
});

export const outcomeSchema = z.enum([
  "in_progress",
  "completed",
  "partial",
  "no_sources",
  "no_difference",
  "insufficient_evidence",
  "source_unavailable",
  "rate_limited",
  "timeout",
  "cancelled",
]);

const versionState = z.enum(["affected", "unaffected", "unknown"]);
// `file` is the address that was read, where the link for a reader opens another page. Absent in files from before 26 December 2026.
const effect = z.strictObject({
  record: text(40), says: opt(300), by: opt(160), kinds: z.array(z.strictObject({ id: text(12), name: text(200), can: z.array(text(80)).max(20), url: z.string().regex(/^https:\/\/cwe\.mitre\.org\/data\/definitions\/\d{1,5}\.html$/) })).max(2),
  products: z.array(text(200)).max(24), product_count: z.number().int().nonnegative(),
});
const newsPlace = z.strictObject({ publisher: text(160), text: text(300), url: text(600), sha256: z.string().regex(/^[0-9a-f]{64}$/), file: opt(600).optional() });
const inquiryId = z.string().regex(/^[0-9a-f]{64}$/);
export const inquiryItemSchema = z.strictObject({
  id: inquiryId, subject: text(40).nullable(), origin: text(80), origin_id: text(100),
  hypothesis: text(600), open_question: text(600), next_step: text(600), expected_evidence: text(80),
  evidence_status_now: z.enum(["documents_compared", "journal_basis_only"]),
  loss_form: z.enum(["temporal_loss", "semantic_loss", "instruction_loss"]).nullable(),
  related_phenomenon: z.enum(["representation_divergence", "delivery_gap"]).nullable(), loss_claimed: z.literal(false),
  chain_positions: z.array(z.string().regex(/^N(?:0[1-9]|1[0-7])$/)).max(17), fields: z.array(text(160)).max(2048),
  basis_ids: z.array(text(200)).max(16384), seed_ids: z.array(text(80)).max(16384),
  evidence_refs: z.array(text(20)).max(16384), comparison_ids: z.array(text(20)).max(2048),
  // "answered" only when a fixed rule reads the answer from recorded values. A question that was asked is not an answered one.
  status: z.enum(["open", "answered"]), answer: text(600).optional(),
});
export const inquiryReportSchema = z.strictObject({
  schema: z.literal("sil-explorer/inquiry/v1"), run_id: text(40), window_days: z.number().int().min(1).max(30),
  candidates: z.number().int().nonnegative(), evaluated: z.number().int().min(0).max(2048), omitted_by_budget: z.number().int().nonnegative(),
  deferred: z.array(z.strictObject({ id: inquiryId, origin_id: text(100), subject: text(40).nullable(), question: text(600) })).max(16384),
  // What gave no question of its own, and why. It stays in the journal and in this result.
  set_aside: z.array(z.strictObject({ reason: text(200), count: z.number().int().positive() })).max(24).optional(),
  deferred_tasks: z.array(z.strictObject({reason: text(300), subject: text(300)})).max(16384),
  stop_reason: text(80), requests: z.number().int().nonnegative(), request_limit: z.union([z.literal(180), z.literal(215)]), runtime_limit_seconds: z.union([z.literal(240), z.literal(360)]),
  inquiries: z.array(inquiryItemSchema).max(2048), sha256: inquiryId,
}).superRefine((r, ctx) => {
  const ids = [...r.inquiries.map(i => i.id), ...r.deferred.map(i => i.id)];
  if (r.candidates !== ids.length || new Set(ids).size !== ids.length || r.evaluated !== r.inquiries.length ||
      r.omitted_by_budget !== r.deferred.length || r.requests > r.request_limit)
    ctx.addIssue({ code: "custom", message: "Inquiry counts or budgets are inconsistent" });
});
export type InquiryItem = z.infer<typeof inquiryItemSchema>;

export const findingSchema = z.strictObject({
  schema: z.enum(["sil-explorer/finding/v1", "sil-explorer/finding/v2", "sil-explorer/finding/v3"]),
  run_id: text(40),
  final: z.boolean(),
  origin: z.literal("live_research"),
  outcome: outcomeSchema,
  evidence_status: z.enum([
    "difference_observed",
    "change_observed",
    "equal_in_examined_records",
    "not_directly_comparable",
    "none",
  ]),
  observed_at: text(40),
  scope: z.strictObject({
    mode: text(12),
    identifiers: z.array(text(40)).max(3),
    focus: z.array(text(40)).max(5),
    keywords: z.array(text(40)).max(3),
    examined_records: z.array(text(40)).max(2048),
    window_days: z.number().int(),
    // Only for a period shorter than a day; window_days is then 1.
    window_hours: z.number().int().min(1).max(23).optional(),
    // The question as it was understood: field keys, named publications in their order, the records it is about.
    fields: z.array(text(20)).max(5).default([]),
    publishers: z.array(text(40)).max(15).default([]),
    directed: z.boolean().default(false),
    records: z.array(text(40)).max(8).default([]),
    // How many records a product or package search matched at the sources; more than were checked means a capped search.
    matched: z.number().int().default(0),
  }),
  answer: text(1200),
  // Results kept from before the conclusion existed have none; they show their answer text instead.
  conclusion: conclusionSchema.nullable().default(null),
  coverage: z.array(coverageSchema).max(24).default([]),
  comparisons: z.array(comparisonSchema).max(2048),
  records: z
    .array(z.strictObject({ id: text(14), publisher: text(160), record: text(40), url: text(600) }))
    .max(16384),
  links: z
    .array(z.strictObject({ from: text(14), to: text(14), directed: z.boolean(), label: text(120), claims: z.array(text(20)).max(2048).default([]) }))
    .max(16384),
  sources: z
    .array(
      z.strictObject({
        publisher: text(60),
        host: text(60),
        retrieved: z.number().int(),
        problems: z.array(z.strictObject({ status: text(30), count: z.number().int() })).max(8),
      }),
    )
    .max(24),
  not_established: z.array(text(4000)).max(256),
  // Results kept from before this field existed have none.
  open_questions: z
    .array(
      z.strictObject({
        text: text(4000),
        record: text(40),
        subject: z.enum(["deadline", "instruction", "versions", "severity", "status"]).nullable(),
      }),
    )
    .max(256)
    .default([]),
  evidence: z.array(evidenceSchema).max(16384),
  integrity: integritySchema.optional(),
  review: reviewSchema.optional(),
  external_sources: z.array(externalSourceSchema).max(27).optional(),
  // One fact per row, followed over the 17 functions of the chain: every station the run saw, and the ones it did not see.
  chains_omitted: z.number().int().positive().optional(),
  chains: z.array(z.strictObject({
    id: text(20), record: text(40), subject: z.enum(["deadline", "instruction", "versions", "severity", "listing", "origin", "products", "detection"]), label: text(80), title: text(400),
    phenomena: z.array(z.enum(["propagation", "persistence", "amplification", "accumulation", "recovery", "return", "omission"])).max(6),
    // Why this chain holds no golden nugget, or null when it does.
    missing: opt(200),
    stations: z.array(z.strictObject({ function: z.string().regex(/^N(?:0[1-9]|1[0-7])$/), step: text(40), publisher: text(160), record: text(40),
      state: z.enum(["changed", "followed", "stopped", "third_value", "waiting", "not_comparable", "not_seen", "names", "leaves_out"]), value: text(300), version_at: opt(40), url: text(600), observation: text(40),
      sha256: z.string().regex(/^(?:[0-9a-f]{64})?$/) })).min(1).max(32),
    comparison_ids: z.array(text(20)).max(2048),
    // Only for a silent gap: what its seed asked in this run, and what stays open.
    follow_up: z.strictObject({ question: text(300), next: text(300), trail: z.array(trailStep).max(64) }).optional(),
  })).max(64).optional(),
  // Golden nuggets: what stands out once a fact is followed over the chain, with the trail of the engine. See docs/golden-nugget.md.
  gold: z.array(z.strictObject({
    id: text(20), chain: text(20), kind: z.enum(["break", "return", "party", "omission"]), record: text(40), title: text(400), why: text(300), otherwise: text(300), known: text(300), next: text(300),
    stopped: z.number().int().nonnegative(),
    trail: z.array(trailStep).min(3).max(64),
  })).max(64).optional(),
  // Unusual text in a source: a key, a command, text for an AI model. Every find, with its passage. Nothing is masked.
  nuggets: z.array(z.strictObject({
    kind: z.enum(["nugget_secret", "nugget_personal", "nugget_ai_instruction", "nugget_hidden", "nugget_command", "nugget_encoded", "nugget_code", "nugget_email"]),
    // What is known about the find. A weak or probably harmless find is reported too, with this status.
    status: z.enum(["unverified", "uncertain", "likely_harmless"]), status_reason: text(300),
    what: text(120), record: text(40),
    places: z.array(z.strictObject({ publisher: text(160), record: text(40), url: text(600), sha256: z.string().regex(/^[0-9a-f]{64}$/), version_at: text(10).optional() })).min(1).max(4096),
    passage: z.string().max(20_000), passage_length: z.number().int().nonnegative(),
    question: text(600), others: text(600), why: text(300), harmless: text(200), next: text(600),
  })).max(2048).optional(),
  // How much was read for this, also when nothing was found.
  nugget_scan: z.strictObject({ files: z.number().int(), found: z.number().int(), shown: z.number().int(), ordinary: z.number().int().nonnegative().optional(), not_read: z.array(z.strictObject({ url: text(600), reason: text(200) })).max(4096) }).optional(),
  // Somebody did what a record said and is still affected. "alert": confirmed in a second place and rated high, or used in attacks. See backend/sil_explorer/fixes.py.
  // What can happen and to which products, for the records that were asked about. See backend/sil_explorer/effects.py.
  effects: z.array(effect).max(12).optional(),
  fixes: z.array(z.strictObject({
    id: text(20), kind: z.enum(["withdrawn", "incomplete", "now_affected", "attacked", "fresh"]), level: z.enum(["alert", "early", "confirmed", "single"]), record: text(40),
    // Every record of an item that holds more than one.
    records: z.array(text(40)).max(60).optional(),
    // Who published it, and the drawing: which record says what. Absent in files from before 26 December 2026.
    who: text(700).optional(), what: opt(600).optional(), heard: opt(400).optional(), effect: effect.nullable().optional(),
    // What the records call the software, and a short name for it. The visitor's own list is held against this on the device (sil.remember.ts).
    names: z.array(text(200)).max(24).optional(), use: opt(80).optional(),
    // What the records say about versions, in the order of the record. The visitor's own version is held against it on the device (sil.versions.ts).
    affected: z.array(z.strictObject({
      record: text(40), maker: opt(120), product: text(200), package: opt(200), registry: opt(20), clear: z.boolean(), default: versionState,
      rows: z.array(z.strictObject({ from: text(60), before: opt(60), last: opt(60), fixed: opt(60), status: versionState })).max(40),
    })).max(40).optional(),
    // Where the lines about the product and about the publisher come from.
    about: z.array(z.strictObject({ publisher: text(160), url: text(600), of: z.enum(["what", "who"]) })).max(6).optional(), trail: z.array(z.strictObject({ name: text(40), value: text(40), state: z.enum(["same", "differs", "unseen"]) })).min(2).max(3).optional(),
    title: text(400), happened: text(700), impact: text(600), said: text(400), do: text(400), rating: opt(40), exploited: z.boolean().nullable(),
    steps: z.array(z.strictObject({ at: text(40), text: text(400), url: text(600), sha256: z.string().regex(/^[0-9a-f]{64}$/), file: opt(600).optional() })).min(1).max(2),
    confirmed: z.array(newsPlace).max(6), behind: z.array(newsPlace).max(6),
  })).max(12).optional(),
  // What the run found out, told in fixed sentences from recorded values. See backend/sil_explorer/story.py.
  stories: z.array(z.strictObject({
    id: text(20), kind: z.enum(["no_version", "turned", "versions", "fix", "products", "context", "arrival"]), record: text(40), records: z.array(text(40)).max(60).optional(), title: text(400), means: text(900),
    steps: z.array(z.strictObject({ at: text(40), text: text(600), url: text(600), sha256: z.string().regex(/^[0-9a-f]{64}$/) })).max(16),
    places: z.array(z.strictObject({ publisher: text(160), text: text(300), url: text(600), observation: text(40), sha256: z.string().regex(/^(?:[0-9a-f]{64})?$/) })).max(12),
    checked: z.array(text(300)).max(6), open: z.array(z.strictObject({ question: text(400), how: text(400) })).max(6),
  })).max(24).optional(),
  // What was new in the CVE list, how much of it was read, and which publications were looked at further.
  publications: z.strictObject({
    listed_records: z.number().int().nonnegative(), read_records: z.number().int().nonnegative(), listed_updates: z.number().int().nonnegative(), read_updates: z.number().int().nonnegative(),
    cut_off: z.boolean(), publications: z.number().int().nonnegative(),
    followed: z.array(z.strictObject({ author: text(80), address: text(600), records: z.number().int().positive(), lead: text(40), products: z.array(text(120)).max(5),
      own_product: z.boolean(), critical_open: z.boolean(), first_at: text(40) })).max(8),
  }).optional(),
  // Questions of an earlier Discovery that travelled along, and what became of them. See backend/sil_explorer/carried.py.
  carried: z.strictObject({
    from_run: text(40), readable: z.boolean(), total: z.number().int().nonnegative(), waiting: z.number().int().nonnegative(), no_step: z.number().int().nonnegative(), expired: z.number().int().nonnegative(),
    asked: z.array(z.strictObject({ question: text(600), record: text(40), step: text(300), outcome: z.enum(["read", "nothing", "not_reached"]), found: opt(400), url: opt(600) })).max(64),
  }).optional(),
  inquiry: inquiryReportSchema.optional(),
  counts: z.strictObject({
    requests: z.number().int(),
    observations: z.number().int(),
    comparisons: z.number().int(),
    different: z.number().int(),
    equal: z.number().int(),
    rounds: z.number().int(),
  }),
}).superRefine((f, ctx) => {
  if (f.schema !== "sil-explorer/finding/v3") {
    if (f.integrity || f.review || f.external_sources || f.nuggets || f.nugget_scan || f.gold || f.chains || f.chains_omitted || f.carried || f.fixes || f.stories || f.publications || f.inquiry) ctx.addIssue({ code: "custom", message: "Legacy findings cannot claim v3 verification" });
    return;
  }
  const revisions = new Map(f.comparisons.filter((c) => c.kind === "revision").map((c) => [c.id, c]));
  const rows = f.chains ?? [];
  if ((f.chains_omitted && rows.length !== 64) || new Set(rows.map((c) => c.id)).size !== rows.length ||
      rows.some((row) => {
        const first = revisions.get(row.comparison_ids[0] ?? "");
        const needsRevision = row.subject !== "products" && row.subject !== "detection";
        return needsRevision !== (row.comparison_ids.length > 0) || new Set(row.comparison_ids).size !== row.comparison_ids.length || row.comparison_ids.some((id, index) => {
          const c = revisions.get(id);
          const prior = revisions.get(row.comparison_ids[index - 1] ?? "");
          return !c || c.record !== row.record || c.field !== first?.field || c.panels[1]?.channel !== first.panels[1]?.channel ||
            (prior && Date.parse(prior.panels[1]?.effective_at ?? "") > Date.parse(c.panels[1]?.effective_at ?? ""));
        });
      })) ctx.addIssue({ code: "custom", message: "Invalid chain revision history or coverage" });
  const chains = new Set((f.chains ?? []).filter((c) => c.missing === null).map((c) => c.id));
  if ((f.gold ?? []).length !== chains.size || new Set(f.gold?.map((n) => n.chain)).size !== chains.size || (f.gold ?? []).some((n) => !chains.has(n.chain))) ctx.addIssue({ code: "custom", message: "A golden nugget without its chain" });
  const i = f.integrity;
  const ids = new Set(f.comparisons.map(c => c.id));
  const refs = new Set(f.evidence.map(e => e.ref));
  const panels = [...f.comparisons.flatMap(c => c.panels), ...(f.external_sources ?? []).flatMap(s => s.panels)];
  const valid = i && f.review && f.external_sources && ids.size === f.comparisons.length && refs.size === f.evidence.length &&
    i.retained === ids.size && i.evidence_count === refs.size && f.counts.comparisons === ids.size &&
    i.generated === i.validated + i.rejected && i.validated === i.retained + i.omitted_by_safety_limit &&
    i.omitted_ids.length === i.omitted_by_safety_limit && new Set(i.omitted_ids).size === i.omitted_ids.length &&
    i.omitted_ids.every(id => !ids.has(id)) && i.complete === (i.omitted_by_safety_limit === 0) &&
    i.omitted_reason === (i.complete ? null : "safety_limit") && i.retained <= i.limit &&
    i.full_values_unavailable === f.evidence.filter(e => e.value_full === null).length &&
    panels.every(p => p.evidence_ref === null || refs.has(p.evidence_ref)) &&
    f.comparisons.every(c => c.sil_classification !== undefined) &&
    f.evidence.every(e => e.value_full !== undefined && e.value_display !== undefined && e.value_sha256 !== undefined &&
      e.value_len !== undefined && e.truncated_for_display !== undefined && e.recovery !== undefined &&
      (e.value_full === null ? e.recovery === "unavailable" && e.value_len === null && e.value_sha256 === null :
        e.recovery === "complete" && e.value_len === Array.from(e.value_full).length && e.value_sha256 !== null)) &&
    (f.final ? i.verification.state === "verified" : i.verification.state === "pending") &&
    (i.verification.state === "verified" ? [i.verification.journal_ok, i.verification.captures_ok, i.verification.revisions_recomputed, i.verification.report_reproduced].every(v => v === true) :
      [i.verification.journal_ok, i.verification.captures_ok, i.verification.revisions_recomputed, i.verification.report_reproduced].every(v => v === null));
  if (f.inquiry && (!f.final || f.scope.mode !== "inquiry" || f.inquiry.run_id !== f.run_id || f.inquiry.window_days !== f.scope.window_days || f.inquiry.requests !== f.counts.requests || !f.inquiry.inquiries.every(q => q.evidence_refs.every(ref => refs.has(ref)) && q.comparison_ids.every(id => ids.has(id))))) ctx.addIssue({ code: "custom", message: "Inquiry is not linked to the verified run" });
  if (f.final && f.scope.mode === "inquiry" && !f.inquiry) ctx.addIssue({ code: "custom", message: "Missing final inquiry report" });
  if (!valid) ctx.addIssue({ code: "custom", message: "Audit counts, evidence or verification are inconsistent" });
});

/** Where a follow-up began: the result, the item in it and its title. It only leads back; it is no evidence and no answer. */
export const originSchema = z.strictObject({ run: z.string().regex(/^[0-9a-f]{32}$/), item: z.string().min(1).max(300), title: z.string().max(600) });
export type Origin = z.infer<typeof originSchema>;

export const statusSchema = z.strictObject({
  id: z.string().regex(/^[0-9a-f]{32}$/),
  state: z.enum(["queued", "running", "finished", "failed", "cancelled", "interrupted"]),
  phase: z.enum(["queued", "preparing", "searching", "fetching", "comparing", "checking"]),
  phase_label: text(60),
  cancel_requested: z.boolean(),
  started_at: opt(40),
  updated_at: opt(40),
  created_at: text(40),
  scope: z.strictObject({
    mode: text(12),
    identifiers: z.array(text(40)).max(3),
    focus: z.array(text(40)).max(5),
    keywords: z.array(text(40)).max(3),
    fields: z.array(text(20)).max(5).default([]),
    publishers: z.array(text(40)).max(15).default([]),
    directed: z.boolean().default(false),
    window_days: z.number().int().nullable().default(null),
    window_hours: z.number().int().min(1).max(23).optional(),
  }),
  progress: z.strictObject({
    requests: z.number().int(),
    round: z.number().int(),
    records: z.number().int(),
    comparisons: z.number().int(),
  }),
  // What a running check can already tell; a finished run has none.
  live: z.strictObject({ now: text(160), found: z.array(text(240)).max(60), found_total: z.number().int().nonnegative(), seconds_limit: z.number().int().nonnegative() }).optional(),
  partial_available: z.boolean(),
  final_available: z.boolean(),
  outcome: z.union([outcomeSchema, z.literal("backend_error")]).nullable(),
  // Set by this page, never by the engine: the result was opened from a file, so it is no check of this device.
  imported: z.literal(true).optional(),
  // Set by this page as well: the item that this check goes on from.
  origin: originSchema.optional(),
});

export const runListSchema = z.strictObject({ runs: z.array(statusSchema).max(60) });

export const resultSchema = z.strictObject({
  id: z.string().regex(/^[0-9a-f]{32}$/),
  available: z.boolean(),
  final: z.boolean(),
  finding: findingSchema.nullable(),
});

export const historyFindingSchema = z.strictObject({
  id: text(20),
  kind: text(40),
  kind_label: text(60),
  title: text(200),
  loss_type: text(40),
  loss_type_label: text(80),
  evidence_status: text(60),
  evidence_status_label: text(120),
  category: z.enum([
    "historical_documented",
    "historical_hypothesis",
    "comparison_without_loss_classification",
  ]),
  parties: z.array(z.strictObject({ name: text(120), role: text(120) })).max(12),
  handoff: text(300),
  finding: text(900),
  limit: text(900),
  sources: z
    .array(
      z.strictObject({
        id: text(40),
        title: text(300),
        url: opt(600),
        links: z.number().int(),
        recheck: opt(20),
      }),
    )
    .max(60),
  pdf_page: z.number().int(),
});

export const historySchema = z.strictObject({
  available: z.literal(true),
  origin: z.literal("historical_documented_research"),
  dossier_version: text(10),
  edition_date: text(20),
  evidence_cutoff: text(20),
  language: text(5),
  title: text(100),
  classification_note: text(900),
  manifest_verified: z.literal(true),
  files_checked: z.number().int(),
  pinned_commit: text(40),
  pdf_url: text(400),
  json_url: text(400),
  manifest_url: text(400),
  findings: z.array(historyFindingSchema).max(40),
});

export type Panel = z.infer<typeof panelSchema>;
export type Conclusion = z.infer<typeof conclusionSchema>;
export type Coverage = z.infer<typeof coverageSchema>;
export type Comparison = z.infer<typeof comparisonSchema>;
export type Evidence = z.infer<typeof evidenceSchema>;
export type Finding = z.infer<typeof findingSchema>;
export type RunStatus = z.infer<typeof statusSchema>;
export type RunResult = z.infer<typeof resultSchema>;
export type History = z.infer<typeof historySchema>;
export type HistoryFinding = z.infer<typeof historyFindingSchema>;

export type BackendProblem =
  | "backend_unavailable"
  | "busy"
  | "rejected"
  | "not_found"
  | "invalid_response";

export type Reply<T> = { ok: true; data: T } | { ok: false; problem: BackendProblem };
