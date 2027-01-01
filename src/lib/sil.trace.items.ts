// The second layer of an Agent Trace: its open questions, the projects that can be followed and what agents did, each once. It only orders.
import { insideRepo, STAGE, STATE, type AgentTrace, type TraceProject, type TraceQuestion, type TraceStep } from "./sil.trace";

export type TraceItem = { key: string; kind: "Question" | "Project" | "Agent at work" | "Step"; title: string; text: string | null; body: { type: "step"; step: TraceStep; questions: TraceQuestion[] } | { type: "project"; project: TraceProject } };
const KINDS = ["Question", "Project", "Agent at work", "Step"] as const;
export const MOST = 5;

export function traceItems(trace: Pick<AgentTrace, "steps" | "questions" | "projects">): TraceItem[] {
  const asked = new Map(trace.questions.map((q) => [q.id, q]));
  const steps = trace.steps.map((step): TraceItem => {
    const questions = step.questions.flatMap((id) => asked.get(id) ?? []);
    const [first] = questions;
    return { key: `s-${step.id}`, kind: first ? "Question" : insideRepo(step) ? "Agent at work" : "Step", title: first ? first.question : step.headline, text: first ? step.headline : `${STAGE[step.stage]} · ${STATE[step.state]}`, body: { type: "step", step, questions } };
  });
  const projects = trace.projects.toSorted((a, b) => Number(b.suggested) - Number(a.suggested)).map((project): TraceItem => ({ key: `p-${project.repo}`, kind: "Project", title: project.repo, text: project.title, body: { type: "project", project } }));
  return KINDS.flatMap((kind) => [...steps, ...projects].filter((i) => i.kind === kind));
}

/** At most five to start with: one of every kind, then the rest in order. The same question on two steps stands there once, and so does a project that is followed already. */
export function topTraceItems(items: readonly TraceItem[]): TraceItem[] {
  const open = items.filter((i, at) => !(i.body.type === "project" && i.body.project.followed) && !(i.body.type === "step" && i.body.step.state === "not_established" && i.kind === "Step") && items.findIndex((x) => x.title === i.title) === at);
  const chosen = new Set([...new Set([...KINDS.flatMap((kind) => open.find((i) => i.kind === kind) ?? []), ...open])].slice(0, MOST));
  return items.filter((i) => chosen.has(i));
}
