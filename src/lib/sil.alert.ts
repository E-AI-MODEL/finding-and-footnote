// A high alert: a source holds something that can do harm as it stands. It is shown before anything else, on the
// screen and in every export, in the words of the source. The other nuggets are worth a look but raise no alarm:
// a code block is normal in an advisory, and an alarm that always sounds is no alarm.
import type { Finding } from "./sil.schema";

export type Nugget = NonNullable<Finding["nuggets"]>[number];

const HIGH = new Set<Nugget["kind"]>(["nugget_secret", "nugget_personal", "nugget_ai_instruction", "nugget_command"]);

const NAME: Record<Nugget["kind"], string> = {
  nugget_secret: "Possible live key or token in a public source",
  nugget_personal: "Possible private conversation or phone numbers in a public source",
  nugget_ai_instruction: "Possible prompt injection: a source gives orders to an AI model",
  nugget_command: "A source holds a command that downloads and runs code at once",
  nugget_hidden: "Invisible characters in a source",
  nugget_encoded: "Long encoded text in a source",
  nugget_code: "Active code in a source",
};

export const ALERT_LIMIT = "Found by its form. Not tested, so it can also be an example or a fake.";

export const nuggetName = (n: Nugget): string => NAME[n.kind];
export const highAlerts = (finding: { nuggets?: Finding["nuggets"] }): Nugget[] => (finding.nuggets ?? []).filter((n) => HIGH.has(n.kind));

/** The alert as plain text lines, for the top of an export. */
export function alertLines(finding: Finding): string[] {
  const alerts = highAlerts(finding);
  if (alerts.length === 0) return [];
  return [
    `> # HIGH ALERT`,
    ...alerts.flatMap((n) => [
      ">",
      `> **${nuggetName(n)}**`,
      ">",
      `> - Where: ${n.publisher}, ${n.record}: ${n.url}`,
      ...(n.quote ? [`> - Text in the source: ${n.quote}`] : []),
      `> - Do now: ${n.next}`,
    ]),
    ">",
    `> ${ALERT_LIMIT}`,
    "",
  ];
}
