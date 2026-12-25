// To check: a source holds something that can do harm as it stands. It has not been confirmed by a second source; news that has is in sil.news.ts. It is shown before anything else, on the
// screen and in every export, in the words of the source. The kind decides the colour, never whether a passage is shown:
// the finds that raise no alarm stand in the same report with their passage, and the alert says how many there are.
// A find that is probably harmless, such as the documentation of an AI product that describes its own tags, is no alarm.
import type { Finding } from "./sil.schema";

export type Nugget = NonNullable<Finding["nuggets"]>[number];

const HIGH = new Set<Nugget["kind"]>(["nugget_secret", "nugget_personal", "nugget_ai_instruction", "nugget_command"]);

const NAME: Record<Nugget["kind"], string> = {
  nugget_secret: "Possible live key, token or password in a public source",
  nugget_personal: "Possible private conversation or phone numbers in a public source",
  nugget_ai_instruction: "Possible prompt injection: a source gives orders to an AI model",
  nugget_command: "A source holds a command that downloads and runs code at once",
  nugget_hidden: "Invisible characters in a source",
  nugget_encoded: "Long encoded text in a source",
  nugget_code: "Active code in a source",
  nugget_email: "E-mail address in a source",
};

const STATUS: Record<Nugget["status"], string> = { unverified: "Not verified", uncertain: "Uncertain", likely_harmless: "Probably harmless" };

/** The status of a find with the reason for it. */
export const nuggetStatus = (n: Nugget): string => `${STATUS[n.status]}. ${n.status_reason}`;
/** The passage, and a plain statement when the report holds only the start of a very long one. */
export const passageNote = (n: Nugget): string | null => (n.passage_length > n.passage.length ? `The first ${n.passage.length} of ${n.passage_length} characters. The source holds the rest.` : null);
export const placeText = (p: Nugget["places"][number]): string => [p.publisher, p.record, p.version_at ? `version of ${p.version_at}` : "", p.url].filter(Boolean).join(", ");
/** What was read, also when nothing was found, so silence never looks like a clean result. */
export function scanText(finding: Pick<Finding, "nugget_scan">): string | null {
  const s = finding.nugget_scan;
  if (!s) return null;
  return `${s.files} captured files read for unusual text; ${s.found} found${s.ordinary ? `, and ${s.ordinary} ordinary contact ${s.ordinary === 1 ? "address" : "addresses"} only counted` : ""}${s.shown < s.found ? `, ${s.shown} shown here` : ""}${s.not_read.length > 0 ? `; ${s.not_read.length} ${s.not_read.length === 1 ? "file was" : "files were"} not read in full` : ""}. Attachments and comments under an issue are not retrieved.`;
}

export const nuggetName = (n: Nugget): string => NAME[n.kind];
export const highAlerts = (finding: { nuggets?: Finding["nuggets"] }): Nugget[] => (finding.nuggets ?? []).filter((n) => HIGH.has(n.kind) && n.status !== "likely_harmless");
export const otherNuggets = (finding: { nuggets?: Finding["nuggets"] }): Nugget[] => {
  const alerts = new Set(highAlerts(finding));
  return (finding.nuggets ?? []).filter((n) => !alerts.has(n));
};
/** The passage as a Markdown code block that the passage itself cannot close. */
export function passageBlock(n: Nugget, before = ""): string[] {
  const fence = "`".repeat(Math.max(3, ...[...n.passage.matchAll(/`+/g)].map((m) => m[0].length + 1)));
  return [fence, ...n.passage.split("\n"), fence, ...(passageNote(n) ? [passageNote(n) ?? ""] : [])].map((line) => `${before}${line}`);
}

/** The alert as plain text lines, for the top of an export. */
export function alertLines(finding: Finding): string[] {
  const alerts = highAlerts(finding);
  if (alerts.length === 0) return [];
  return [
    `> # TO CHECK, NOT CONFIRMED YET`,
    ...alerts.flatMap((n) => [
      ">",
      `> **${nuggetName(n)}**`,
      ">",
      `> Status: ${nuggetStatus(n)}`,
      ">",
      ...passageBlock(n, "> "),
      ">",
      ...n.places.map((p) => `> - Where: ${placeText(p)}`),
      `> - Do now: ${n.next}`,
    ]),
    ">",
    ...(otherNuggets(finding).length > 0 ? [`> ${otherNuggets(finding).length} other ${otherNuggets(finding).length === 1 ? "find stands" : "finds stand"} under "Unusual text".`] : []),
    "",
  ];
}

/** An address that is a whole data field: one line says it all, so these stand together in one list. */
export const isBareAddress = (n: Nugget): boolean => n.kind === "nugget_email" && !/\s/.test(n.passage.trim());
