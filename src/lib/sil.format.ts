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

/** The first sentence of the answer as headline, the rest as body. */
export function splitAnswer(answer: string): { lead: string; detail: string } {
  const cut = answer.search(/[.?!]”? (?=[A-ZÀ-Ý])/);
  if (cut <= 0) return { lead: answer, detail: "" };
  const lead = answer.slice(0, answer.indexOf(" ", cut));
  return { lead, detail: answer.slice(lead.length + 1) };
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
