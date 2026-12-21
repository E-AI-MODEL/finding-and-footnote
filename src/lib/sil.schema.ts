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
  recorded_value: text(420),
  version_at: opt(40),
  source_url: text(600),
  locator: text(900),
  sha256: opt(64),
  retrieved_at: opt(40),
  commit: opt(40),
  fragment: opt(420),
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

export const findingSchema = z.strictObject({
  schema: z.enum(["sil-explorer/finding/v1", "sil-explorer/finding/v2"]),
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
    examined_records: z.array(text(40)).max(20),
    window_days: z.number().int(),
    // The question as it was understood: field keys, named publications in their order, the records it is about.
    fields: z.array(text(20)).max(5).default([]),
    publishers: z.array(text(40)).max(7).default([]),
    directed: z.boolean().default(false),
    records: z.array(text(40)).max(8).default([]),
    // How many records a product or package search matched at the sources; more than were checked means a capped search.
    matched: z.number().int().default(0),
  }),
  answer: text(1200),
  // Results kept from before the conclusion existed have none; they show their answer text instead.
  conclusion: conclusionSchema.nullable().default(null),
  coverage: z.array(coverageSchema).max(12).default([]),
  comparisons: z.array(comparisonSchema).max(40),
  records: z
    .array(z.strictObject({ id: text(14), publisher: text(160), record: text(40), url: text(600) }))
    .max(200),
  links: z
    .array(z.strictObject({ from: text(14), to: text(14), directed: z.boolean(), label: text(120), claims: z.array(text(20)).max(40).default([]) }))
    .max(300),
  sources: z
    .array(
      z.strictObject({
        publisher: text(60),
        host: text(60),
        retrieved: z.number().int(),
        problems: z.array(z.strictObject({ status: text(30), count: z.number().int() })).max(8),
      }),
    )
    .max(12),
  not_established: z.array(text(400)).max(16),
  // Results kept from before this field existed have none.
  open_questions: z
    .array(
      z.strictObject({
        text: text(300),
        record: text(40),
        subject: z.enum(["deadline", "instruction", "versions", "severity", "status"]).nullable(),
      }),
    )
    .max(8)
    .default([]),
  evidence: z.array(evidenceSchema).max(320),
  counts: z.strictObject({
    requests: z.number().int(),
    observations: z.number().int(),
    comparisons: z.number().int(),
    different: z.number().int(),
    equal: z.number().int(),
    rounds: z.number().int(),
  }),
});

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
    publishers: z.array(text(40)).max(7).default([]),
    directed: z.boolean().default(false),
    window_days: z.number().int().nullable().default(null),
  }),
  progress: z.strictObject({
    requests: z.number().int(),
    round: z.number().int(),
    records: z.number().int(),
    comparisons: z.number().int(),
  }),
  partial_available: z.boolean(),
  final_available: z.boolean(),
  outcome: z.union([outcomeSchema, z.literal("backend_error")]).nullable(),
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
