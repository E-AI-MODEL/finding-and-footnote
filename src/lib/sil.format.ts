import type { Finding } from "./sil.schema";

const DATE = new Intl.DateTimeFormat("nl-NL", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
const TIME = new Intl.DateTimeFormat("nl-NL", { hour: "2-digit", minute: "2-digit", timeZone: "UTC" });

/** A recorded timestamp as a Dutch date; time is shown only when the source gave one. */
export function formatMoment(value: string | null): string | null {
  if (!value) return null;
  const date = new Date(value.length === 10 ? `${value}T00:00:00Z` : value);
  if (Number.isNaN(date.getTime())) return null;
  const hasTime = value.length > 10 && !/T00:00:00(\.0+)?(Z|\+00:00)$/.test(value);
  return hasTime ? `${DATE.format(date)}, ${TIME.format(date)} UTC` : DATE.format(date);
}

/** Splits two values into shared start, differing middle and shared end. */
export function diffParts(a: string, b: string): { head: string; midA: string; midB: string; tail: string } {
  let start = 0;
  const limit = Math.min(a.length, b.length);
  while (start < limit && a[start] === b[start]) start += 1;
  let end = 0;
  while (end < limit - start && a[a.length - 1 - end] === b[b.length - 1 - end]) end += 1;
  return {
    head: a.slice(0, start),
    midA: a.slice(start, a.length - end),
    midB: b.slice(start, b.length - end),
    tail: a.slice(a.length - end),
  };
}

export const ROLE_LABEL: Record<string, string> = {
  source: "Oorspronkelijke bron",
  later: "Nieuwere versie",
  earlier: "Oudere versie",
};

export function panelLabel(kind: string, role: string, index: number): string {
  if (kind === "lineage" || kind === "revision") return ROLE_LABEL[role] ?? `Bron ${index + 1}`;
  return `Bron ${String.fromCharCode(65 + index)}`;
}

const LOCAL = new Intl.DateTimeFormat("nl-NL", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

/** A moment in the viewer's own time zone. Client-rendered lists only: the server's zone differs. */
export function formatLocal(value: string | null): string | null {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : LOCAL.format(date);
}

const CVE = /\bCVE-\d{4}-\d{4,7}\b/gi;
const GHSA = /\bGHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\b/gi;

/**
 * Identifiers a text names, as a hint while typing. The research service decides for itself
 * (backend/sil_explorer/interpret.py); it examines at most three.
 */
export function findIdentifiers(typed: string): { used: string[]; dropped: string[] } {
  const text = typed
    .replace(/\bCVE[\s_:-]*((?:19|20)\d{2})[\s_-]+(\d{4,7})\b/gi, "CVE-$1-$2")
    .replace(/(?<![\w.-])((?:19|20)\d{2})-(\d{4,7})(?![\w-])/g, "CVE-$1-$2")
    .replace(/\bGHSA((?:[\s_-]+[23456789cfghjmpqrvwx]{4}){3})\b/gi, (_, tail: string) => `GHSA-${(tail.toLowerCase().match(/[0-9a-z]{4}/g) ?? []).join("-")}`);
  const cves = [...new Set((text.match(CVE) ?? []).map((m) => m.toUpperCase()))].toSorted();
  const ghsas = [...new Set((text.match(GHSA) ?? []).map((m) => `GHSA${m.slice(4).toLowerCase()}`))].toSorted();
  const all = [...cves, ...ghsas];
  return { used: all.slice(0, 3), dropped: all.slice(3) };
}

/** The answer as separate sentences. A full stop inside a quoted source value does not end one. */
export function answerSentences(answer: string): string[] {
  const out: string[] = [];
  let start = 0;
  for (const match of answer.matchAll(/[.?!]”? (?=[“A-ZÀ-Ý0-9])/g)) {
    const end = match.index + match[0].length - 1;
    const part = answer.slice(start, end);
    if ((part.match(/“/g) ?? []).length !== (part.match(/”/g) ?? []).length) continue;
    out.push(part);
    start = end + 1;
  }
  const rest = answer.slice(start).trim();
  return rest ? [...out, rest] : out;
}

export type Verdict = "different" | "changed" | "equal" | "side_by_side" | "none";

/**
 * What the comparisons that belong to the question show. Changes outside the question are
 * counted apart, so the headline never claims a change the question was not about.
 */
export function verdict(comparisons: readonly { relevant: boolean; result: string }[]): { kind: Verdict; aside: number } {
  const asked = comparisons.filter((c) => c.relevant);
  const has = (...results: string[]) => asked.some((c) => results.includes(c.result));
  const kind: Verdict = has("different", "earlier_value_shown", "both_values_shown")
    ? "different"
    : has("changed")
      ? "changed"
      : has("equal")
        ? "equal"
        : asked.length > 0
          ? "side_by_side"
          : "none";
  const aside = comparisons.filter((c) => !c.relevant && (c.result === "changed" || c.result === "different")).length;
  return { kind, aside };
}

// The word that makes the research service look at one subject, per subject it reports.
const SUBJECT: Record<string, { word: string; label: string }> = {
  "de deadline": { word: "deadline", label: "Deadline van" },
  "de ernst": { word: "ernst", label: "Ernst van" },
  "kwetsbare versies": { word: "versies", label: "Kwetsbare versies van" },
  "wat je moet doen": { word: "advies", label: "Advies bij" },
  "de status": { word: "status", label: "Status van" },
};

/** A search that asks the same thing again, built from what the service understood. The question itself is not kept. */
export function scopeQuery(scope: Pick<Finding["scope"], "identifiers" | "focus" | "keywords">): string {
  const words = scope.focus.map((label) => SUBJECT[label]?.word).filter((word): word is string => Boolean(word));
  return [...scope.identifiers, ...scope.keywords, ...words].join(" ");
}

/** Searches that follow from a result: other numbers it came across, and subjects not asked about yet. */
export function followUps(scope: Pick<Finding["scope"], "identifiers" | "focus" | "examined_records">): { label: string; query: string }[] {
  const { identifiers, focus, examined_records: examined } = scope;
  const others = examined
    .filter((record) => !identifiers.includes(record) && findIdentifiers(record).used.length > 0)
    .slice(0, 4)
    .map((record) => ({ label: `Ook tegengekomen: ${record}`, query: record }));
  const subjects = identifiers
    .slice(0, 2)
    .flatMap((id) =>
      Object.entries(SUBJECT)
        .filter(([label]) => !focus.includes(label))
        .map(([, subject]) => ({ label: `${subject.label} ${id}`, query: `${id} ${subject.word}` })),
    )
    .slice(0, 5);
  return [...subjects, ...others];
}

const SUBJECT_WORD = { deadline: "deadline", instruction: "advies", versions: "versies", severity: "ernst", status: "status" } as const;

/** The questions the research itself left open. Each gets a search, unless that search is the one just done. */
export function openLeads(finding: { open_questions: Finding["open_questions"]; scope: Pick<Finding["scope"], "identifiers" | "focus" | "keywords"> }): { text: string; query: string | null }[] {
  const used = new Set([scopeQuery(finding.scope)]);
  return finding.open_questions.map((question) => {
    const query = question.subject ? `${question.record} ${SUBJECT_WORD[question.subject]}` : question.record;
    const fresh = !used.has(query);
    used.add(query);
    return { text: question.text, query: fresh ? query : null };
  });
}

export function elapsed(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

/** The validated finding as a plain-text report. Adds nothing that is not in the finding. */
export function findingToMarkdown(finding: Finding, results: Record<string, { text: string }>): string {
  const lines = [
    "# SIL Explorer: resultaat",
    "",
    `${finding.final ? "Gecontroleerd in de bronnen" : "Tussenstand van een lopende controle"} op ${formatMoment(finding.observed_at) ?? finding.observed_at}.`,
    finding.scope.identifiers.length > 0 ? `Gezocht op: ${finding.scope.identifiers.join(", ")}.` : "",
    "",
    "## Antwoord",
    "",
    finding.answer,
    "",
    "## Wat we niet weten",
    "",
    ...finding.not_established.map((item) => `- ${item}`),
    "",
    ...(finding.open_questions.length > 0 ? ["## Vragen die nog openstaan", "", ...finding.open_questions.map((q) => `- ${q.text}`), ""] : []),
    "## Vergelijkingen",
  ];
  for (const c of finding.comparisons) {
    lines.push("", `### ${c.field_label} (${c.record}): ${results[c.result]?.text ?? c.result}`, "");
    lines.push(c.relation.directed ? c.relation.label : "Vergeleken; niet bekend wie van wie overneemt", "");
    c.panels.forEach((panel, i) => {
      const moment = formatMoment(panel.effective_at ?? panel.published_at);
      lines.push(`- ${panelLabel(c.kind, panel.role, i)}, ${panel.publisher}${moment ? `, ${moment}` : ""}: ${panel.value}`, `  ${panel.url}`);
    });
    for (const note of [c.timing, ...c.notes]) if (note) lines.push("", note);
  }
  lines.push("", "## Bronnen", "");
  for (const s of finding.sources) lines.push(`- ${s.publisher} (${s.host}): ${s.retrieved} opgehaald`);
  return `${lines.filter((line, i) => !(line === "" && lines[i - 1] === "")).join("\n")}\n`;
}
