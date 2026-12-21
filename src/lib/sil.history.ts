// What leaves the archive: a historical case never travels without its classification, its edition and its source.
import { findIdentifiers } from "./sil.format";
import type { History, HistoryFinding } from "./sil.schema";

export const CATEGORY: Record<HistoryFinding["category"], string> = {
  historical_documented: "Eerder vastgesteld",
  historical_hypothesis: "Vermoeden",
  comparison_without_loss_classification: "Alleen vergeleken",
};

const QUALIFIER: Record<HistoryFinding["category"], string> = {
  historical_documented: "Eerder vastgesteld in historisch onderzoek.",
  historical_hypothesis: "Dit is een vermoeden, geen vastgestelde bevinding.",
  comparison_without_loss_classification: "Hier is alleen vergeleken; er is geen informatieverlies vastgesteld.",
};

type Dossier = Pick<History, "dossier_version" | "edition_date" | "pdf_url">;

/** The text behind "Kopieer" on a historical case. */
export function caseText(f: HistoryFinding, dossier: Dossier): string {
  return [
    `${f.id} · ${CATEGORY[f.category]}: ${f.title}`,
    "",
    f.finding,
    "",
    `Classificatie: ${CATEGORY[f.category]}. ${QUALIFIER[f.category]} (${f.evidence_status_label})`,
    `Beperking: ${f.limit}`,
    `Bron: SIL-dossier ${dossier.dossier_version} (${dossier.edition_date}), p. ${f.pdf_page}. ${dossier.pdf_url}#page=${f.pdf_page}`,
    "Niet opnieuw gecontroleerd: dit is historisch onderzoek, geen nieuwe waarneming.",
  ].join("\n");
}

/** The same case as a file, with its sources. */
export function caseMarkdown(f: HistoryFinding, dossier: Dossier): string {
  const lines = [
    `# ${f.id}: ${f.title}`,
    "",
    `**${CATEGORY[f.category]}.** ${QUALIFIER[f.category]} Niet opnieuw gecontroleerd.`,
    "",
    f.finding,
    "",
    `- Classificatie in het dossier: ${f.evidence_status_label}`,
    `- Beperking: ${f.limit}`,
    `- Wie: ${f.parties.map((p) => `${p.name} (${p.role})`).join(", ")}`,
    `- Van wie naar wie: ${f.handoff}`,
    `- Bron: SIL-dossier ${dossier.dossier_version} (${dossier.edition_date}), p. ${f.pdf_page}. ${dossier.pdf_url}#page=${f.pdf_page}`,
    "",
    "## Bronnen in het dossier",
    "",
    ...f.sources.map((s) => `- ${s.id}: ${s.title}${s.url ? ` ${s.url}` : ""}`),
  ];
  return `${lines.join("\n")}\n`;
}

const FIELD_HINTS: [RegExp, string][] = [
  [/due date|deadline|remediation date/i, "deadline"],
  [/severity|cvss/i, "ernst"],
  [/affected version|version range|boundar/i, "versies"],
  [/required action|instruction/i, "advies"],
];
const PARTY_WORD: [RegExp, string][] = [
  [/\bCISA\b|\bKEV\b/i, "cisa"],
  [/\bNVD\b/i, "nvd"],
  [/GitHub Advisory|\bGHSA\b/i, "github advisory"],
  [/\bOSV\b/i, "osv"],
];
const ISSUE = /^https:\/\/github\.com\/[^/]+\/[^/]+\/issues\/\d+/;

export type Recheck = { query: string; issues: string[]; skipped: number };

/**
 * The search that checks a historical case again, keeping more than its number: the field it is about and the
 * publications it names. Also says which links of the case this search cannot aim at. Null when the case names no record.
 */
export function caseRecheck(f: HistoryFinding): Recheck | null {
  const text = `${f.title} ${f.finding} ${f.handoff} ${f.sources.map((s) => s.title).join(" ")}`;
  const ids = findIdentifiers(text).used;
  if (ids.length === 0) return null;
  const fields = FIELD_HINTS.filter(([pattern]) => pattern.test(text)).map(([, word]) => word);
  const who = `${f.parties.map((p) => p.name).join(" ")} ${f.sources.map((s) => s.title).join(" ")}`;
  const publishers = PARTY_WORD.filter(([pattern]) => pattern.test(who)).map(([, word]) => word);
  const issues = [...new Set(f.sources.flatMap((s) => (s.url && ISSUE.test(s.url) ? [s.url] : [])))];
  if (issues.length > 0) publishers.push("github-meldingen");
  const reachable = /^https:\/\/github\.com\/(cisagov\/kev-data|github\/advisory-database|CVEProject\/cvelistV5)\//;
  const skipped = f.sources.filter((s) => s.url && !ISSUE.test(s.url) && !reachable.test(s.url)).length;
  return { query: [...ids, ...fields.slice(0, 1), ...publishers.slice(0, 3)].join(" "), issues, skipped };
}
