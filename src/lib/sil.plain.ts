// The engine's questions in everyday words. Fixed rules; no model writes them. The exact question stays with the evidence
// and in every export, and a question that no rule knows is shown as the engine wrote it.
import { formatMoment } from "./sil.format";
import { groupBy, sameKind } from "./sil.groups";
import type { InquiryItem } from "./sil.schema";
import { fieldLabel } from "./sil.summary";

const day = (value: string): string => formatMoment(value.slice(0, 10)) ?? value;
const low = (label: string): string => (/^[A-Z][a-z]/.test(label) ? label.charAt(0).toLowerCase() + label.slice(1) : label);

function changed(record: string, field: string, at: string): string {
  const [kind = "", place] = field.split(/:(.*)/s);
  if (kind === "commit_mention") return `${place ?? "A repository"} mentioned ${record} again on ${day(at)}. What changed there?`;
  if (kind.startsWith("issue_")) return `A public issue about ${record} changed on ${day(at)}. Why?`;
  if (kind === "adp_containers") return `Another party than the maker changed its part of ${record} on ${day(at)}. What did it change?`;
  if (kind === "nvd_change") return `NVD changed ${record} on ${day(at)}. Why?`;
  if (kind === "references" || kind === "references_count") return `The links in ${record} changed on ${day(at)}. Where did that come from?`;
  return `The ${low(fieldLabel(field, field.replaceAll("_", " ")))} of ${record} changed on ${day(at)}. Why?`;
}

function claimed(kind: string, text: string): string | null {
  if (kind === "relation") {
    const named = /^(\S+) (?:issue #\d+ |recorded a commit ).*?\bnames ((?:CVE|GHSA)-[\w-]+)/.exec(text);
    if (named) return `${named[1] ?? ""} mentions ${named[2] ?? ""}. Where does it get its information?`;
    const linked = /^(\S+) added a reference to (\S+) /.exec(text);
    return linked ? `${linked[1] ?? ""} now points to ${linked[2] ?? ""}. Do they say the same?` : null;
  }
  if (kind === "explanation") {
    const first = /^(\S+) gained [\s\S]*?; (\S+) shows the same/.exec(text);
    return first ? `${first[1] ?? ""} had a new link before ${first[2] ?? ""} did. Did the advisory take it from there?` : null;
  }
  return kind === "model" ? "Is there something here that our own method does not cover?" : null;
}

export function plainQuestion(text: string, subject: string | null = null): string {
  const change = /^What explains the recorded change in (\S+) \/ (.+) between \S+ and (\S+)\?$/.exec(text);
  if (change) return changed(change[1] ?? "", change[2] ?? "", change[3] ?? "");
  const claim = /recorded statement: “\[(\w+)\] ([\s\S]*)/.exec(text);
  if (claim) return claimed(claim[1] ?? "", claim[2] ?? "") ?? text;
  const fresh = /^When do (.+) carry the newly published (\S+), and/.exec(text);
  if (fresh) return `${fresh[2] ?? ""} is new. When do ${fresh[1] ?? ""} show it, and do they say the same?`;
  const fits = /^Which explanation fits the recorded change of (\S+)\?$/.exec(text);
  if (fits) return `${fits[1] ?? ""} was changed. Which explanation fits?`;
  if (subject && text.startsWith("Do downstream records reflect the newly listed KEV entry")) return `CISA now lists ${subject} as exploited. Did other sources pass on the deadline and the instructions?`;
  if (subject && text.startsWith("Did a substantive scope, severity or instruction change accompany the NVD update")) return `NVD updated ${subject}. Did something important change?`;
  return text;
}

export const TOP = 3;
/** The question without the record that it is about. Two records with the same question are one kind. */
const asks = (q: InquiryItem): string => `${q.origin}|${q.subject ? q.open_question.replaceAll(q.subject, "") : q.open_question}`;

/** The first questions in the engine's own reading order, one of each kind, so three different things stand on top. No score. */
export function topQuestions(items: readonly InquiryItem[], answered: ReadonlySet<string>): InquiryItem[] {
  const open = items.filter((q) => q.status === "open" && !q.origin.startsWith("nugget_") && !q.origin.startsWith("agent_") && !answered.has(q.id));
  const first = sameKind(open, (q) => q).flatMap((same) => same.slice(0, 1));
  return groupBy(first, asks).flatMap((same) => same.slice(0, 1)).slice(0, TOP);
}
