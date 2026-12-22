// Agent Trace: the report the engine makes of one log and one public page, and its Markdown export.
import { z } from "zod";

const text = (max: number) => z.string().max(max);
const count = z.number().int().nonnegative();
const digest = z.string().regex(/^[0-9a-f]{64}$/);
const stage = z.enum(["policy", "start", "control", "action"]);
const state = z.enum(["documented", "observed", "not_established"]);

const stepSchema = z.strictObject({
  id: text(40), stage, state, at: text(40).nullable(), headline: text(400), note: text(300),
  facts: z.array(z.strictObject({ label: text(40), value: text(2000), observation: text(40) })).max(2000),
  source: text(200), url: z.string().max(600).startsWith("https://").nullable(), place: text(60), sha256: digest.nullable(), raw: text(2000).nullable(),
  questions: z.array(text(20)).max(50),
});
const questionSchema = z.strictObject({
  id: text(20), missing: z.enum(["scope", "control", "origin"]), question: text(500), why: text(500), next: text(400),
  // The journal entries this question rests on. `gap` is the engine's own gap; null when it follows from two recorded lines.
  basis: z.array(text(80)).max(100), gap: text(80).nullable(),
});
export const agentTraceSchema = z.strictObject({
  schema: z.literal("sil-explorer/agent-trace/v1"), example: z.boolean(), created_at: text(40),
  inputs: z.array(z.strictObject({ kind: z.enum(["log", "page"]), name: text(200), url: text(600).nullable(), sha256: digest.nullable(), version_at: text(40).nullable(), status: text(40), entries: count })).min(1).max(2),
  verdict: z.strictObject({ access: text(300), access_state: state, agent: text(300), agent_state: state, both: text(500), basis: z.array(text(40)).max(10) }).nullable(),
  steps: z.array(stepSchema).max(1100),
  questions: z.array(questionSchema).max(5000),
  unplaced: z.array(z.strictObject({ line: count, reason: text(300), raw: text(2000) })).max(1000),
  limits: z.array(text(1000)).max(10),
  journal: z.strictObject({ events: count, head: digest, observations: count }),
  sha256: digest,
});
export type AgentTrace = z.infer<typeof agentTraceSchema>;
export type TraceStep = AgentTrace["steps"][number];
export type TraceQuestion = AgentTrace["questions"][number];
export type TraceRequest = { example: boolean; log: { name: string; text: string } | null; page: string | null };
export const traceReplySchema = z.discriminatedUnion("ok", [
  z.strictObject({ ok: z.literal(true), trace: agentTraceSchema }),
  z.strictObject({ ok: z.literal(false), problem: text(300) }),
]);

export const STAGE: Record<TraceStep["stage"], string> = { policy: "Policy change", start: "Start or handover", control: "Control", action: "Action" };
export const STATE: Record<TraceStep["state"], string> = { documented: "Documented", observed: "Observed", not_established: "Not established" };
export const MISSING: Record<TraceQuestion["missing"], string> = { scope: "Scope not visible", control: "Control not visible", origin: "Origin not visible" };

/** The public pages that can be read, the same fixed list as in backend/sil_explorer/agent_docs.py. */
export const PAGES = [
  ["copilot:agent-settings", "GitHub Copilot: agent settings"], ["copilot:block-agentic-features", "GitHub Copilot: block agentic features"],
  ["entra:conditional-access-agents", "Microsoft Entra: conditional access for agents"], ["entra:disable-agent-identities", "Microsoft Entra: disable agent identities"],
  ["openai:human-in-the-loop", "OpenAI Agents SDK: human in the loop"], ["openai:guardrails", "OpenAI Agents SDK: guardrails"],
  ["claude-code:changelog", "Claude Code: changelog"], ["gemini-cli:policy-engine", "Gemini CLI: policy engine"], ["gemini-cli:trusted-folders", "Gemini CLI: trusted folders"],
  ["grok-build:background-tasks", "Grok Build: background tasks"], ["grok-build:permissions", "Grok Build: permissions"],
  ["mistral-vibe:configuration", "Mistral Vibe: configuration"], ["mistral-vibe:shell-tools", "Mistral Vibe: shell tools"],
  ["mcp:authorization-security", "MCP: authorization security"], ["mcp:tools", "MCP: tools"],
] as const;

export const stepTime = (at: string | null): string => (at ? `${at.slice(0, 10)} ${at.slice(11, 19)} UTC` : "No time");

function block(raw: string): string[] {
  const fence = "`".repeat(Math.max(3, ...[...raw.matchAll(/`+/g)].map((m) => m[0].length + 1)));
  return ["", `  ${fence}`, ...raw.split("\n").map((line) => `  ${line}`), `  ${fence}`];
}

/** The whole trace as Markdown. The same three words as on the screen: documented, observed, not established. */
export function traceToMarkdown(trace: AgentTrace): string {
  const asked = new Map(trace.questions.map((q) => [q.id, q]));
  const v = trace.verdict;
  return [
    "# Agent Trace", "",
    ...(trace.example ? ["This is an invented example. It says nothing about a real product or organization.", ""] : []),
    ...(v ? ["## Source access and agent", "", `- Source access (${STATE[v.access_state].toLowerCase()}): ${v.access}`, `- Agent (${STATE[v.agent_state].toLowerCase()}): ${v.agent}`, `- ${v.both}`, ""] : []),
    "## Timeline", "",
    ...trace.steps.flatMap((s) => [
      `### ${STAGE[s.stage]}: ${s.headline}`, "", `- Status: ${STATE[s.state]}`, `- Time: ${stepTime(s.at)}`,
      `- Source: ${s.source}, ${s.place}${s.url ? `, ${s.url}` : ""}${s.sha256 ? ` (SHA-256: ${s.sha256})` : ""}`, `- Note: ${s.note}`,
      ...s.facts.map((f) => `- ${f.label}: ${f.value} (${f.observation})`),
      ...s.questions.flatMap((id) => { const q = asked.get(id); return q ? [`- Question, ${MISSING[q.missing].toLowerCase()}: ${q.question}`, `  - Why: ${q.why}`, `  - Next step: ${q.next}`, `  - Journal entries: ${q.basis.join(", ")}`] : []; }),
      ...(s.raw ? block(s.raw) : []), "",
    ]),
    ...(trace.unplaced.length > 0 ? ["## Lines without a place", "", ...trace.unplaced.flatMap((u) => [`- Entry ${u.line}: ${u.reason}`, ...block(u.raw)]), ""] : []),
    "## Limits", "", ...trace.limits.map((line) => `- ${line}`), "- An open question is not a finding and does not establish information loss.", "",
    "## Evidence", "",
    ...trace.inputs.map((i) => `- ${i.kind === "log" ? "Supplied log" : "Public page"}: ${i.name}, ${i.entries} ${i.kind === "log" ? "entries" : "sentences"}${i.version_at ? `, version of ${i.version_at.slice(0, 10)}` : ""}${i.sha256 ? `, SHA-256 ${i.sha256}` : `, not read (${i.status.replaceAll("_", " ")})`}`),
    `- NGBSE journal: ${trace.journal.events} events, ${trace.journal.observations} observations, last hash ${trace.journal.head}`,
    `- SHA-256 of this trace: ${trace.sha256}`, "",
  ].join("\n");
}
