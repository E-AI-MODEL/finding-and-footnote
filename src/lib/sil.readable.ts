// Turns the structured version data a source publishes into lines a person can read.
// It only rewrites the form: every value shown comes from the source's own data, and the
// original text stays available next to it.

export type ReadableRow = { title: string; lines: string[] };
export type Readable = { rows: ReadableRow[]; cut: boolean };

const KEY: Record<string, string> = {
  version: "versie",
  lessThan: "lager dan",
  lessThanOrEqual: "tot en met",
  versionType: "soort",
  changes: "daarna",
  at: "vanaf",
  introduced: "vanaf",
  fixed: "opgelost in",
  last_affected: "laatste kwetsbare versie",
  limit: "tot",
  identifier: "versie",
};
const ORDER = ["introduced", "version", "at", "lessThan", "lessThanOrEqual", "fixed", "last_affected", "limit", "status", "changes"];
const STATUS: Record<string, string> = { affected: "kwetsbaar", unaffected: "niet kwetsbaar", unknown: "onbekend" };
const CPE_RANGE = ["vanaf", "hoger dan", "tot en met", "lager dan"];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function rank(key: string): number {
  const at = ORDER.indexOf(key);
  return at < 0 ? ORDER.length : at;
}

function parse(text: string): unknown {
  try {
    const value: unknown = JSON.parse(text);
    return value;
  } catch {
    return undefined;
  }
}

/** Parses JSON that may have been cut off, by closing what is open at the last complete item. */
function parseLoose(text: string): { value: unknown; cut: boolean } | null {
  const whole = parse(text);
  if (whole !== undefined) return { value: whole, cut: false };
  const stops: { at: number; close: string }[] = [];
  const open: string[] = [];
  let inString = false;
  let escaped = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text.charAt(i);
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
    } else if (ch === '"') inString = true;
    else if (ch === "[") open.push("]");
    else if (ch === "{") open.push("}");
    else if (ch === "]" || ch === "}") open.pop();
    else if (ch === ",") stops.push({ at: i, close: open.toReversed().join("") });
  }
  for (const stop of stops.toReversed().slice(0, 40)) {
    const value = parse(text.slice(0, stop.at) + stop.close);
    if (value !== undefined) return { value, cut: true };
  }
  return null;
}

/** A source value that is itself JSON text is read as data. */
function unwrap(value: unknown): unknown {
  if (typeof value !== "string" || !/^[[{]/.test(value)) return value;
  const inner = parse(value);
  return inner === undefined ? value : inner;
}

function describe(input: unknown): string {
  const value = unwrap(input);
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value)) return value.map(describe).filter(Boolean).join("; ");
  if (!isRecord(value)) return "";
  return Object.entries(value)
    .toSorted(([a], [b]) => rank(a) - rank(b))
    .map(([key, item]) => {
      const text = describe(item);
      if (!text) return "";
      if (key === "status") return STATUS[text] ?? text;
      return `${KEY[key] ?? key} ${text}`;
    })
    .filter(Boolean)
    .join(", ");
}

function firstKey(input: unknown): number {
  const value = unwrap(input);
  const key = isRecord(value) ? Object.keys(value).toSorted((a, b) => rank(a) - rank(b))[0] : undefined;
  return key === undefined ? ORDER.length : rank(key);
}

/** "cpe:2.3:a:apache:log4j:2.0:beta9:…" as "apache log4j 2.0 beta9". */
function cpeName(cpe: string): string {
  const parts = cpe.split(":");
  const named = [parts[3], parts[4], parts[5], parts[6]].filter((part): part is string => Boolean(part) && part !== "*" && part !== "-");
  return named.length > 0 ? named.join(" ").replaceAll("_", " ") : cpe;
}

function scalar(value: unknown): value is string | number {
  return typeof value === "string" || typeof value === "number";
}

function row(item: unknown, channel: string): ReadableRow | null {
  if (typeof item === "string") return { title: item.startsWith("cpe:2.3:") ? cpeName(item) : item, lines: [] };
  if (isRecord(item)) return { title: "", lines: [describe(item)] };
  if (!Array.isArray(item)) return null;
  const cells: unknown[] = item;
  const head = cells[0];
  if (typeof head === "string" && head.startsWith("cpe:2.3:")) {
    const range = CPE_RANGE.map((label, i) => {
      const cell = cells[i + 1];
      return scalar(cell) ? `${label} ${String(cell)}` : "";
    }).filter(Boolean);
    const lines = range.length > 0 ? [range.join(", ")] : [];
    if (cells[5] === false) lines.push("zelf niet kwetsbaar");
    return { title: cpeName(head), lines };
  }
  if (channel === "github-api" && cells.length === 4 && !cells.some(Array.isArray)) {
    const range = describe(cells[2]);
    const patched = describe(cells[3]);
    return {
      title: [cells[0], cells[1]].filter(scalar).join(" · "),
      lines: [range ? `kwetsbaar: ${range}` : "", patched ? `opgelost in ${patched}` : ""].filter(Boolean),
    };
  }
  const title = cells.filter(scalar).join(" · ");
  const lines = cells
    .filter(Array.isArray)
    .flatMap((list: unknown[]) => list.toSorted((a, b) => firstKey(a) - firstKey(b)).map(describe))
    .filter(Boolean);
  return title || lines.length > 0 ? { title, lines } : null;
}

/** Structured source data as readable rows, or null when the value is ordinary text. */
export function readable(value: string, channel: string): Readable | null {
  if (!value.startsWith("[")) return null;
  const parsed = parseLoose(value.endsWith("…") ? value.slice(0, -1) : value);
  if (!parsed || !Array.isArray(parsed.value)) return null;
  // The last item of a value that was cut off is incomplete, so it is left out rather than shown half.
  const items: unknown[] = parsed.cut ? parsed.value.slice(0, -1) : parsed.value;
  const rows = items.map((item) => row(item, channel)).filter((item): item is ReadableRow => item !== null);
  return rows.length > 0 ? { rows, cut: parsed.cut || value.endsWith("…") } : null;
}
