// What a run found out, as the engine's fixed sentences tell it. This file only orders and prints; it adds no statement.
import { formatMoment } from "./sil.format";
import type { Finding } from "./sil.schema";

export type Story = NonNullable<Finding["stories"]>[number];

/** The story that leads: only one about what a record says. A copy that leaves something out, or a new arrival, never takes the headline. */
export const mainStory = (finding: Pick<Finding, "stories">): Story | undefined => (finding.stories ?? []).find((s) => s.kind !== "context" && s.kind !== "arrival");

/** Every record that a story is about. Records that changed together are told once. */
export const recordsOf = (s: Story): string[] => s.records ?? [s.record];
/** Every record that the news above is about. */
export const inNews = (finding: Pick<Finding, "fixes">): Set<string> => new Set((finding.fixes ?? []).flatMap((n) => [n.record, ...(n.records ?? [])]));
/** The stories about something that the news does not tell already. */
export function untold(finding: Pick<Finding, "fixes" | "stories">): Story[] {
  const told = inNews(finding);
  return (finding.stories ?? []).filter((s) => !recordsOf(s).every((id) => told.has(id)));
}
/** Below the news these are the other changes, so the heading says so. */
export const storyTitle = (finding: Pick<Finding, "fixes">): string => ((finding.fixes ?? []).length > 0 ? "What else changed" : "What happened");

export const STORY_LIMIT = "What someone who used this information saw or did is not in public sources.";
export const stepTime = (at: string): string => formatMoment(at) ?? at;

/** The section for a report file. */
export function storyLines(finding: Finding): string[] {
  const all = finding.stories ?? [];
  if (all.length === 0) return [];
  return ["", `### ${storyTitle(finding)}`, "", ...all.flatMap((s) => [`#### ${s.title}`, "", ...(s.means ? [s.means, ""] : []),
    ...(s.steps.length > 0 ? [...s.steps.map((x) => `- ${stepTime(x.at)}: ${x.text}${x.url ? ` ${x.url}` : ""}`), ""] : []),
    ...(s.places.length > 0 ? ["In other sources, as read in this run:", "", ...s.places.map((p) => `- ${p.publisher}: ${p.text}${p.url ? ` ${p.url}` : ""}`), ""] : []),
    ...(s.checked.length > 0 ? [`Checked: ${s.checked.join(" ")}`, ""] : []),
    ...(s.open.length > 0 ? ["Still open:", "", ...s.open.map((o) => `- ${o.question} ${o.how}`), ""] : [])]), STORY_LIMIT];
}
