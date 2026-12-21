// Turns the structured version data a source publishes into ranges a person can read.
// It only rewrites the form: every value shown comes from the source's own data, and the
// original text stays available next to it.

export type ReadableRow = { title: string; lines: string[]; range: string; fixed: string };
export type Readable = { rows: ReadableRow[]; cut: boolean };

const STATUS: Record<string, string> = { affected: "affected", unaffected: "not affected", unknown: "unknown" };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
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
  // Only close the outer array after a complete item. Never invent a partial
  // nested record by closing its braces.
  const stops: number[] = [];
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
    else if (ch === "]" || ch === "}") {
      open.pop();
      if (open.length === 1 && open[0] === "]") stops.push(i + 1);
    }
    else if (ch === "," && open.length === 1 && open[0] === "]") stops.push(i);
  }
  if (!inString && open.length === 1 && open[0] === "]") stops.push(text.trimEnd().length);
  for (const stop of stops.toReversed()) {
    const value = parse(text.slice(0, stop) + "]");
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

function scalar(value: unknown): value is string | number {
  return typeof value === "string" || typeof value === "number";
}

function text(value: unknown): string {
  const inner = unwrap(value);
  if (scalar(inner)) return String(inner);
  if (isRecord(inner) && scalar(inner["identifier"])) return String(inner["identifier"]);
  return "";
}

/** "cpe:2.3:a:apache:log4j:2.0:beta9:…" as "apache log4j 2.0 beta9". */
function cpeName(cpe: string): string {
  const parts = cpe.split(":");
  const named = [parts[3], parts[4], parts[5], parts[6]].filter((part): part is string => Boolean(part) && part !== "*" && part !== "-");
  return named.length > 0 ? named.join(" ").replaceAll("_", " ") : cpe;
}

type Range = { range: string; fixed: string };

const join = (parts: string[]) => parts.filter(Boolean).join(", ");

/** One version entry of a CVE record: {version, lessThan, lessThanOrEqual, status, changes}. */
function cveRange(input: unknown): Range | null {
  const v = unwrap(input);
  if (!isRecord(v)) return null;
  const from = text(v["version"]);
  const below = text(v["lessThan"]);
  const upTo = text(v["lessThanOrEqual"]);
  const lower = from && from !== "0" && from !== "*" && (below || upTo) ? `>= ${from}` : "";
  // Some publishers write a whole range in the version itself ("< 0.31.0"); that is kept as written.
  const range = below || upTo ? join([lower, below ? `< ${below}` : `<= ${upTo}`]) : /^[<>=]/.test(from) ? from : from ? `= ${from}` : "";
  const status = text(v["status"]);
  const changes = Array.isArray(v["changes"]) ? v["changes"].map(unwrap).filter(isRecord) : [];
  const fixedAt = changes.filter((c) => text(c["status"]) === "unaffected").map((c) => text(c["at"])).filter(Boolean);
  const note = status && status !== "affected" ? ` (${STATUS[status] ?? status})` : "";
  return range ? { range: range + note, fixed: fixedAt.join(", ") } : null;
}

/** The events of one OSV range, in any order: introduced, fixed, last_affected, limit. */
function osvRange(events: unknown[]): Range | null {
  const all = events.map(unwrap).filter(isRecord);
  const pick = (key: string) => all.map((e) => text(e[key])).filter(Boolean);
  const starts = pick("introduced");
  const introduced = starts.filter((v) => v !== "0");
  const fixed = pick("fixed");
  const last = pick("last_affected");
  const limit = pick("limit");
  if (starts.length > 1 || fixed.length + last.length + limit.length > 1) {
    // The pinned extractor sorts and flattens events across ranges. Their original
    // pairing cannot be recovered from this representation alone.
    return { range: "Range pairing unavailable; " + join(all.flatMap((e) => Object.entries(e).filter(([key, value]) => ["introduced", "fixed", "last_affected", "limit"].includes(key) && scalar(value)).map(([key, value]) => `${key}: ${text(value)}`))), fixed: "" };
  }
  const range = join([introduced.length > 0 ? `>= ${introduced.join(" / ")}` : "", fixed.length > 0 ? `< ${fixed.join(" / ")}` : "", last.length > 0 ? `<= ${last.join(" / ")}` : "", fixed.length === 0 && last.length === 0 && limit.length > 0 ? `< ${limit.join(" / ")}` : ""]);
  if (!range && all.length === 0) return null;
  return { range: range || "all versions", fixed: fixed.join(", ") };
}

function make(title: string, ranges: Range[]): ReadableRow[] {
  if (ranges.length > 0) return ranges.map((r) => ({ title, lines: [r.range, r.fixed ? `fixed in ${r.fixed}` : ""].filter(Boolean), range: r.range, fixed: r.fixed }));
  return title ? [{ title, lines: [], range: "", fixed: "" }] : [];
}

function row(item: unknown, channel: string): ReadableRow[] {
  if (typeof item === "string") return make(item.startsWith("cpe:2.3:") ? cpeName(item) : item, []);
  if (isRecord(item)) {
    const range = cveRange(item);
    return range ? make("", [range]) : [];
  }
  if (!Array.isArray(item)) return [];
  const cells: unknown[] = item;
  const head = cells[0];
  if (typeof head === "string" && head.startsWith("cpe:2.3:")) {
    const [fromIncl, fromExcl, toIncl, toExcl] = [cells[1], cells[2], cells[3], cells[4]].map((cell) => (scalar(cell) ? String(cell) : ""));
    const range = join([fromIncl ? `>= ${fromIncl}` : "", fromExcl ? `> ${fromExcl}` : "", toIncl ? `<= ${toIncl}` : "", toExcl ? `< ${toExcl}` : ""]);
    const note = cells[5] === false ? "not vulnerable itself" : "";
    const version = head.split(":")[5];
    const exact = version && version !== "*" && version !== "-" ? `= ${version}` : "";
    return make(cpeName(head), [{ range: join([range || exact || "all listed versions", note]), fixed: "" }]);
  }
  const title = cells.filter(scalar).filter((_, i) => channel !== "github-api" || i < 2).join(" · ");
  if (channel === "github-api" && cells.length === 4 && !cells.some(Array.isArray)) {
    const range = text(cells[2]);
    const fixed = text(cells[3]);
    return make([cells[0], cells[1]].filter(scalar).join(" · "), range || fixed ? [{ range: range || "see source", fixed }] : []);
  }
  const lists = cells.filter(Array.isArray);
  if (channel === "osv-api" || channel === "advisory-db-git") {
    const range = osvRange(lists.flat());
    return make(title, range ? [range] : []);
  }
  const ranges = lists.flatMap((list: unknown[]) => list.map(cveRange)).filter((r): r is Range => r !== null);
  return make(title, ranges);
}

/** Structured source data as readable rows, or null when the value is ordinary text. */
export function readable(value: string, channel: string): Readable | null {
  if (!value.startsWith("[")) return null;
  const parsed = parseLoose(value.endsWith("…") ? value.slice(0, -1) : value);
  if (!parsed || !Array.isArray(parsed.value)) return null;
  const items: unknown[] = parsed.value;
  const rows = items.flatMap((item) => row(item, channel));
  return rows.length > 0 ? { rows, cut: parsed.cut || value.endsWith("…") } : null;
}

/** A source value that is a list of plain texts, such as reference links. Null for anything else. */
export function listValue(value: string): { items: string[]; cut: boolean } | null {
  if (!value.startsWith("[")) return null;
  const parsed = parseLoose(value.endsWith("…") ? value.slice(0, -1) : value);
  if (!parsed || !Array.isArray(parsed.value)) return null;
  const all: unknown[] = parsed.value;
  const items = all.filter((item): item is string => typeof item === "string");
  return items.length === all.length && items.length > 0 ? { items, cut: parsed.cut || value.endsWith("…") } : null;
}
