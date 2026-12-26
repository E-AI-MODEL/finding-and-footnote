// The drawing of records on a line, filled with what a result holds. It draws only recorded values and says so when
// something was not seen; a line compares two records and never claims that one took its value from the other.
import { chainOf, silentGaps, type Chain, type Station } from "./sil.gold";
import { LEVEL, listChange, ratings, sameBase, wordChange } from "./sil.reading";
import type { Comparison, Finding } from "./sil.schema";
import { fieldLabel, groupComparisons, onlySmall, publisherName } from "./sil.summary";
import type { AgentTrace } from "./sil.trace";

export type TrailRecord = { name: string; value: string; state: "same" | "differs" | "unseen" };
export type Trail = { records: TrailRecord[]; note: string };

export const COMPARES = "Lines compare records. They don’t show that one took its value from the other.";
const SHORT = 24;
const day = (value: string): string => (/^\d{4}-\d{2}-\d{2}/.test(value) ? new Date(`${value.slice(0, 10)}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }) : value);
const nothing = (value: string): boolean => ["", "null", "absent", "empty", "[]"].includes(value.trim());
/** A value that fits under a drawing, or null when only the evidence can show it. */
function short(value: string): string | null {
  const said = day(value.trim());
  return !nothing(value) && said.length <= SHORT && !/^[[{]/.test(said) ? said : null;
}

const STATION: Record<Station["state"], TrailRecord["state"]> = { changed: "same", followed: "same", names: "same", waiting: "unseen", not_comparable: "unseen", not_seen: "unseen", stopped: "differs", third_value: "differs", leaves_out: "differs" };
const SAID: Record<Station["state"], string> = { changed: "Changed", followed: "Followed", names: "Names it", waiting: "Not yet", not_comparable: "Not comparable", not_seen: "Not seen", stopped: "Former value", third_value: "Another value", leaves_out: "Leaves it out" };

export function chainTrail(chain: Chain): Trail | null {
  const start = chain.stations.find((s) => s.state === "changed" || s.state === "names");
  const kept = chain.stations.find((s) => s.state === "followed" && s.publisher !== start?.publisher);
  const off = chain.stations.find((s) => STATION[s.state] === "differs" && s.publisher !== start?.publisher && s.publisher !== kept?.publisher);
  const used = [start, kept, off].filter((s) => s !== undefined);
  return start && off ? { records: used.map((s) => ({ name: publisherName(s.publisher), value: SAID[s.state], state: STATION[s.state] })), note: `${chain.label} of ${chain.record}. ${COMPARES}` } : null;
}

export function pairTrail(c: Comparison): Trail | null {
  const a = c.panels[0], b = c.panels.at(-1);
  if (!a || !b) return null;
  const about = `${fieldLabel(c.field, c.field_label)} of ${c.record}.`;
  if (c.kind === "revision") {
    const list = listChange(c);
    const [old, now] = list ? [`${list.before} listed`, `${list.after} listed`] : [short(a.value), short(b.value)];
    return old && now && old !== now ? { records: [{ name: "Earlier", value: old, state: "same" }, { name: "Later", value: now, state: "differs" }], note: `${about} ${publisherName(a.publisher)} changed its own record.` } : null;
  }
  const [old, now] = [short(a.value), short(b.value)], names = [publisherName(a.publisher), publisherName(b.publisher)] as const;
  if (names[0] === names[1]) return null;
  if (c.result === "equal") return nothing(a.value) || !a.value_present ? null : { records: names.map((name) => ({ name, value: old ?? "Same value", state: "same" as const })), note: `${about} ${COMPARES}` };
  return old && now ? { records: [{ name: names[0], value: old, state: "same" }, { name: names[1], value: now, state: "differs" }], note: `${about} ${COMPARES}` } : null;
}

/** The one drawing on top of a result: what stands out first, or two equal records when nothing does. Null when no drawing would be true. */
export function resultTrail(finding: Finding): Trail | null {
  const gold = finding.gold?.[0], silent = silentGaps(finding)[0];
  const chain = gold ? chainOf(finding, gold) : silent;
  const followed = chain ? chainTrail(chain) : null;
  if (followed) return followed;
  const [rated] = ratings(finding);
  if (rated) {
    // One record per level: "important" is Red Hat's word for high, so those two stand together.
    const levels = [...new Set(rated.said.map((r) => LEVEL[r.word]))].slice(0, 3).map((level) => rated.said.filter((r) => LEVEL[r.word] === level));
    return { records: levels.map((who, i) => ({ name: `${who[0]?.publisher ?? ""}${who.length > 1 ? ` +${who.length - 1}` : ""}`, value: [...new Set(who.map((r) => r.word.charAt(0).toUpperCase() + r.word.slice(1)))].join(" / "), state: i === 0 ? "same" : "differs" })), note: `Severity of ${rated.record}. Red marks another level than the first. Each source has its own scale.` };
  }
  const groups = groupComparisons(finding.comparisons);
  // The drawing belongs to the headline, so the comparison behind it comes first.
  const lead = finding.comparisons.find((c) => c.id === finding.conclusion?.trails[0]);
  const first = (list: Comparison[]) => list.toSorted((a, b) => Number(b === lead) - Number(a === lead));
  const told = [...groups.discrepancies.filter((c) => !sameBase(c)), ...groups.changes.filter((c) => c.relevant && !onlySmall([c]) && !wordChange(c)?.spelling)];
  for (const c of first(told)) {
    const drawn = pairTrail(c);
    if (drawn) return drawn;
  }
  // Equal records are only drawn for a search about named records, and never over a difference that could not be drawn.
  if (told.length > 0 || finding.scope.identifiers.length === 0) return null;
  for (const c of first(groups.equal)) {
    const drawn = pairTrail(c);
    if (drawn) return drawn;
  }
  return null;
}

/** What happened in the followed project, by recorded time: the record, the issue, a kept flag and a merge, or the lack of one. */
export function projectTrail(trace: AgentTrace): Trail | null {
  const project = trace.projects.find((p) => p.followed);
  if (!project) return null;
  const inside = trace.steps.filter((s) => s.url?.startsWith(`https://github.com/${project.repo}/`) && s.at !== null);
  const published = trace.steps.flatMap((s) => s.facts).find((f) => f.field === "published")?.value;
  const issue = inside.find((s) => /^Issue #\d+$/.test(s.place));
  const flag = inside.find((s) => s.place.startsWith("State kept in ") && / kept .+: false for /.test(s.headline));
  const merged = inside.find((s) => / merged pull request #\d+ in /.test(s.headline));
  const dated: (TrailRecord & { at: string })[] = [
    ...(published ? [{ name: "CVE record", value: day(published), state: "same" as const, at: published.slice(0, 10) }] : []),
    ...(issue ? [{ name: issue.place, value: day(issue.at ?? ""), state: "same" as const, at: issue.at ?? "" }] : []),
    ...(flag ? [{ name: "Kept flag", value: / kept (.+: false) for /.exec(flag.headline)?.[1] ?? "false", state: "differs" as const, at: `${flag.at ?? ""}~` }] : []),
    ...(merged ? [{ name: `Merged #${/#(\d+) in /.exec(merged.headline)?.[1] ?? ""}`, value: day(merged.at ?? ""), state: "same" as const, at: merged.at ?? "" }] : []),
  ];
  const records: TrailRecord[] = dated.toSorted((a, b) => a.at.localeCompare(b.at)).map(({ name, value, state }) => ({ name, value, state }));
  if (!merged) records.push({ name: "Merge", value: "Not seen", state: "unseen" });
  return records.length < 2 || inside.length === 0 ? null : { records, note: `${project.repo}, in the order of the recorded times. The order does not show a cause.` };
}
