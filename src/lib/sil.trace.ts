// Agent Trace: the report the engine makes of one log and one public page, and its Markdown export.
import { z } from "zod";

import { plainSigns } from "./sil.format";

const text = (max: number) => z.string().max(max);
const count = z.number().int().nonnegative();
const digest = z.string().regex(/^[0-9a-f]{64}$/);
const stage = z.enum(["policy", "start", "control", "action"]);
const state = z.enum(["documented", "observed", "not_established"]);
// Nothing names an agent, but the traces in the metadata point to one. They are shown with the step.
const stepState = z.enum([...state.options, "inferred"]);

const stepSchema = z.strictObject({
  id: text(40), stage, state: stepState, at: text(40).nullable(), headline: text(400), note: text(300), kind: z.enum(["policy", "start", "handoff", "control", "action"]),
  // Why a step is not established: the log holds such events but none here, the log cannot show it, or that is not known.
  reason: z.enum(["not_recorded", "not_observable", "unknown"]).nullable(),
  facts: z.array(z.strictObject({ field: text(20), label: text(40), value: text(2000), observation: text(40) })).max(2000),
  source: text(200), url: z.string().max(600).startsWith("https://").nullable(), place: text(60), sha256: digest.nullable(), raw: text(2000).nullable(),
  questions: z.array(text(20)).max(50),
});
const questionSchema = z.strictObject({
  id: text(20), missing: z.enum(["scope", "control", "origin"]), question: text(500), why: text(500), next: text(400),
  // The journal entries this question rests on. `gap` is the engine's own gap; null when it follows from two recorded lines.
  basis: z.array(text(80)).max(100), gap: text(80).nullable(),
});
export const agentTraceSchema = z.strictObject({
  schema: z.literal("sil-explorer/agent-trace/v1"), example: z.enum(["connector", "eaiwork"]).nullable(), created_at: text(40),
  inputs: z.array(z.strictObject({ kind: z.enum(["log", "page", "repo", "record"]), name: text(200), url: text(600).nullable(), sha256: digest.nullable(), version_at: text(40).nullable(), status: text(40), entries: count,
    // Only for a log whose lines are tied together, such as that of EAIwork.
    chain: z.strictObject({ state: z.enum(["intact", "broken"]), line: count.nullable(), from_start: z.boolean() }).nullable() })).min(1).max(16),
  // Per publisher: how many sentences were recognised for each step. Zero means not recognised, not absent.
  coverage: z.array(z.strictObject({ id: text(60), name: text(160), pages: count, changed_at: text(40), policy: count, start: count, control: count, action: count })).max(15),
  // Per linked repository: how much of its recent work carries the trace of an agent.
  sources: z.array(z.strictObject({ repo: text(140), pulls: count.nullable(), named: count, likely: count, commits: count.nullable(), commits_named: count })).max(16),
  // Per project that names the CVE: what is visible there. A suggestion rests on these facts; the reader chooses which one is followed.
  projects: z.array(z.strictObject({ repo: text(140), title: text(160), url: z.string().max(600).startsWith("https://github.com/"), issues: count, answers: count, pulls: count, merged: count,
    flag: z.boolean(), many: z.boolean(), suggested: z.boolean(), followed: z.boolean() })).max(200),
  verdict: z.strictObject({ label: text(40), access: text(300), access_state: state, agent: text(300), agent_state: state, both: text(500), basis: z.array(text(40)).max(10) }).nullable(),
  steps: z.array(stepSchema).max(1100),
  questions: z.array(questionSchema).max(5000),
  unplaced: z.array(z.strictObject({ line: count, reason: text(300), raw: text(2000) })).max(1000),
  limits: z.array(text(1000)).max(16),
  journal: z.strictObject({ events: count, head: digest, observations: count }),
  sha256: digest,
});
const several = (n: number, one: string, more: string): string => `${n} ${n === 1 ? one : more}`;
/** What an Agent Trace came to, in a few lines that always stand there, also when a number is zero. */
export function traceOutcome(trace: Pick<AgentTrace, "steps" | "questions">): { headline: string | null; rows: { label: string; text: string; found: boolean }[] } {
  const inState = (wanted: TraceStep["state"]) => trace.steps.filter((s) => s.state === wanted).length;
  const seen = inState("observed"), likely = inState("inferred"), written = inState("documented"), missing = inState("not_established"), asked = trace.questions.length;
  return {
    headline: trace.steps.find((s) => / left a trace in /.test(s.headline))?.headline ?? null,
    rows: [
      { label: "Observed", found: seen > 0, text: seen > 0 ? several(seen, "step stands in a source.", "steps stand in a source.") : "No step was seen in a source." },
      ...(written > 0 ? [{ label: "Documented", found: true, text: several(written, "step is a published text. It does not show what happened.", "steps are published texts. They do not show what happened.") }] : []),
      { label: "Likely", found: likely > 0, text: likely > 0 ? several(likely, "step points to an agent or an automatic run, but no source says so.", "steps point to an agent or an automatic run, but no source says so.") : "Nothing rests on a likely pattern." },
      { label: "Missing", found: missing > 0, text: missing > 0 ? several(missing, "step could not be established.", "steps could not be established.") : "No step of this trace is marked as missing." },
      { label: "Open", found: asked > 0, text: asked > 0 ? several(asked, "question is left.", "questions are left.") : "No question is left." },
    ],
  };
}
export type AgentTrace = z.infer<typeof agentTraceSchema>;
export type TraceStep = AgentTrace["steps"][number];
export type TraceQuestion = AgentTrace["questions"][number];
export type TraceProject = AgentTrace["projects"][number];
export type TraceRequest = { example: AgentTrace["example"]; log: { name: string; text: string } | null; page: string | null };
export const traceReplySchema = z.discriminatedUnion("ok", [
  z.strictObject({ ok: z.literal(true), trace: agentTraceSchema }),
  z.strictObject({ ok: z.literal(false), problem: text(300) }),
]);

export const STAGE: Record<TraceStep["stage"], string> = { policy: "Policy change", start: "Start or handover", control: "Control", action: "Action" };
export const STATE: Record<TraceStep["state"], string> = { documented: "Documented", observed: "Observed", not_established: "Not established", inferred: "Likely" };
export const MISSING: Record<TraceQuestion["missing"], string> = { scope: "Scope not visible", control: "Control not visible", origin: "Origin not visible" };

export const REASON: Record<NonNullable<TraceStep["reason"]>, string> = {
  not_recorded: "This log does record such events. It holds none.", not_observable: "Not observable: this log cannot show it.", unknown: "Whether this source can show it is not known.",
};
export const EXAMPLE: Record<NonNullable<AgentTrace["example"]>, string> = {
  connector: "Invented example. It says nothing about a real product or organization.",
  eaiwork: "Log written by the real EAIwork runner during a test. The task is invented.",
};

/** The publishers whose pages Discovery and Agent Trace read. */
export const PUBLISHERS = [
  ["publisher:docs-claude", "Claude Code"], ["publisher:docs-gemini", "Gemini CLI"], ["publisher:docs-copilot", "GitHub Copilot"], ["publisher:docs-grok", "Grok Build"],
  ["publisher:docs-mcp", "Model Context Protocol"], ["publisher:docs-entra", "Microsoft Entra"], ["publisher:docs-mistral", "Mistral Vibe"], ["publisher:docs-openai", "OpenAI Agents SDK"],
] as const;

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

const KIND: Record<AgentTrace["inputs"][number]["kind"], [string, string]> = { log: ["Supplied log", "entries"], page: ["Public page", "sentences"], repo: ["Public repository", "recent pull requests"], record: ["Public record", "entries"] };

/** Steps about what agents do inside a repository: they run there, their code stands there, or their work changed it. */
export const insideRepo = (s: TraceStep): boolean => /^(Runs here: |Agent code: |Prepared tasks$|What agents changed$|Text aimed at AI$)/.test(s.place);

/** A count beside what was read of it. What could not be read is never shown as zero. */
export const ofRead = (found: number, read: number | null): string => (read === null ? "not read" : `${found} of ${read}`);

/** The number of a vulnerability from what was typed, or null. */
export const cveId = (typed: string): string | null => /^CVE-\d{4}-\d{4,7}$/.exec(plainSigns(typed).trim().toUpperCase())?.[0] ?? null;

/** What is visible in a project, in words. These facts are also the reason for a suggestion. */
export const projectFacts = (p: TraceProject): string[] => [
  ...(p.flag ? ["a program kept a security flag"] : []),
  ...(p.issues > 0 ? [`${several(p.issues, "issue", "issues")}${p.answers > 0 ? ` with ${several(p.answers, "answer", "answers")}` : ", no answers"}`] : []),
  ...(p.pulls > 0 ? [`${several(p.pulls, "pull request", "pull requests")}, ${p.merged > 0 ? `${p.merged} merged` : "none merged"}`] : []),
  ...(p.many ? ["a list of many vulnerabilities"] : []),
];

/** owner/name from a pasted address, or null. The engine checks it again. */
export function repoName(typed: string): string | null {
  const found = /^(?:https?:\/\/)?(?:www\.)?(?:github\.com\/)?([A-Za-z0-9][A-Za-z0-9-]{0,38})\/([A-Za-z0-9_.-]{1,100}?)(?:\.git)?(?:[/?#].*)?$/.exec(typed.trim());
  return found && found[2] !== "." && found[2] !== ".." ? `${found[1] ?? ""}/${found[2] ?? ""}` : null;
}

/** A line of the supplied log, not something that was read on GitHub. */
export const fromLog = (step: TraceStep): boolean => step.state === "observed" && step.raw !== null;

const LONG = 300;

function block(raw: string): string[] {
  if (raw.length > LONG) return [raw.length < 2000 ? `- Entry: ${raw.length} characters, in full in the JSON export` : "- Entry: the JSON export holds its first 2000 characters, the log itself the rest"];
  const fence = "`".repeat(Math.max(3, ...[...raw.matchAll(/`+/g)].map((m) => m[0].length + 1)));
  return ["", `  ${fence}`, ...raw.split("\n").map((line) => `  ${line}`), `  ${fence}`];
}

/**
 * The whole trace as Markdown, with the words of the screen. Each source is described once and then named by number;
 * what is shortened says so. The JSON export holds every value with its place in the journal.
 */
export function traceToMarkdown(trace: AgentTrace): string {
  const asked = new Map(trace.questions.map((q) => [q.id, q]));
  const number = new Map(trace.inputs.map((input, i) => [input.name, i + 1]));
  const v = trace.verdict;
  const told = (s: TraceStep): string[] => [
    `### ${STAGE[s.stage]}: ${s.headline}`, "",
    `- ${STATE[s.state]}, ${stepTime(s.at)}, source ${number.get(s.source) ?? s.source}, ${s.place}`,
    `- ${s.note}${s.reason ? ` ${REASON[s.reason]}` : ""}`,
    ...(s.state === "documented" ? s.facts.map((f) => `- ${f.field === "sentence" ? "" : `${f.label}: `}${f.value}`) : s.facts.length > 0 ? [`- ${s.facts.map((f) => `${f.label}: ${f.value}`).join("; ")}`] : []),
    ...s.questions.flatMap((id) => { const q = asked.get(id); return q ? [`- Question, ${MISSING[q.missing].toLowerCase()}: ${q.question}`, `  - Why: ${q.why}`, `  - Next step: ${q.next}`] : []; }),
    ...(s.raw ? block(s.raw) : []), "",
  ];
  return [
    "# Agent Trace", "",
    ...(trace.example ? [EXAMPLE[trace.example], ""] : []),
    ...(v ? ["## What can both be true", "", `- ${v.label} (${STATE[v.access_state].toLowerCase()}): ${v.access}`, `- Agent (${STATE[v.agent_state].toLowerCase()}): ${v.agent}`, `- ${v.both}`, ""] : []),
    "## Sources", "",
    ...trace.inputs.map((s, i) => `${i + 1}. ${KIND[s.kind][0]}: ${s.name}, ${s.entries} ${KIND[s.kind][1]}${s.version_at ? `, version of ${s.version_at.slice(0, 10)}` : ""}${s.url ? `, ${s.url}` : ""}${s.sha256 ? `, SHA-256 ${s.sha256}` : `, not read (${s.status.replaceAll("_", " ")})`}`), "",
    ...(trace.coverage.length > 0 ? [trace.coverage[0]?.id === "repo" ? "## What the rules cover" : "## What the documentation covers", "", "Number of sentences recognised by fixed words. Zero means not recognised, not absent.", "",
      `| Publisher | ${(["policy", "start", "control", "action"] as const).map((s) => STAGE[s]).join(" | ")} | Last change |`, "| --- | ---: | ---: | ---: | ---: | --- |",
      ...trace.coverage.map((c) => `| ${c.name} | ${c.policy} | ${c.start} | ${c.control} | ${c.action} | ${c.changed_at.slice(0, 10)} |`), ""] : []),
    ...(trace.sources.length > 0 ? ["## Agents in the linked sources", "", "| Repository | Pull requests of an agent | More likely | Commits of an agent |", "| --- | ---: | ---: | ---: |",
      ...trace.sources.map((s) => `| ${s.repo} | ${ofRead(s.named, s.pulls)} | ${s.pulls === null ? "not read" : s.likely} | ${ofRead(s.commits_named, s.commits)} |`), ""] : []),
    ...(trace.projects.length > 0 ? ["## Public projects that name it", "", "Suggested rests on what is visible: an answer, a merged pull request or a kept security flag. It says nothing about importance.", "", "| Project | Visible | Mark |", "| --- | --- | --- |",
      ...trace.projects.map((p) => `| [${p.repo}](${p.url}) | ${projectFacts(p).join("; ")} | ${[p.followed ? "followed" : "", p.suggested ? "suggested" : ""].filter(Boolean).join(", ")} |`), ""] : []),
    ...(trace.steps.some(insideRepo) ? ["## What agents do in this repository", "", ...trace.steps.filter(insideRepo).flatMap(told)] : []),
    "## Timeline", "",
    ...trace.steps.filter((s) => !insideRepo(s)).flatMap(told),
    ...(trace.unplaced.length > 0 ? ["## Lines without a place", "", ...trace.unplaced.flatMap((u) => [`- Entry ${u.line}: ${u.reason}`, ...block(u.raw)]), ""] : []),
    "## Limits", "", ...trace.limits.map((line) => `- ${line}`), "- An open question is not a finding and does not establish information loss.",
    "- Journal references per value and per question are in the JSON export.", "",
    `NGBSE journal: ${trace.journal.events} events, ${trace.journal.observations} observations, last hash ${trace.journal.head}. SHA-256 of this trace: ${trace.sha256}`, "",
  ].join("\n");
}

const COLUMNS = ["time", "step", "agent", "action", "target", "scope", "effect", "source", "result", "actor", "task", "parent", "mission", "policy"] as const;
const STEP: Record<TraceStep["kind"], string> = { policy: "policy", start: "start", handoff: "handoff", control: "check", action: "action" };
const cell = (value: string): string => {
  const safe = /^[=+@-]/.test(value) ? `'${value}` : value; // a spreadsheet would run a value that starts like a formula
  return /[",\n\r]/.test(safe) || safe !== safe.trim() ? `"${safe.replaceAll('"', '""')}"` : safe;
};

/** The placed lines of the log as a short table: the field names once, one line per step. Agent Trace can read it again. */
export function compactLog(trace: AgentTrace): string {
  const rows = trace.steps.filter(fromLog).map((s): Record<string, string> => ({ ...Object.fromEntries(s.facts.map((f) => [f.field, f.value])), time: (s.at ?? "").replace("+00:00", "Z"), step: STEP[s.kind] }));
  const used = COLUMNS.filter((name) => rows.some((row) => row[name]));
  return [used.join(","), ...rows.map((row) => used.map((name) => cell(row[name] ?? "")).join(","))].join("\n") + "\n";
}
