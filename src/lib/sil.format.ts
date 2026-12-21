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
  source: "Bij de bron",
  later: "In de latere versie",
  earlier: "In de eerdere versie",
};

export function panelLabel(kind: string, role: string, index: number): string {
  if (kind === "lineage" || kind === "revision") return ROLE_LABEL[role] ?? `Publicatie ${index + 1}`;
  return `Publicatie ${String.fromCharCode(65 + index)}`;
}
