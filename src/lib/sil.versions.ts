// Holds a version against what a record says about versions, on the device. The rules are those of `status` in
// backend/sil_explorer/fixes.py; versions.test.ts compares the two on real records, so change them together.
import type { News } from "./sil.news";

export type Affected = NonNullable<News["affected"]>[number];
type Version = { parts: number[]; stage: number; step: number; given: number };

const VERSION = /^v?(\d{1,9}(?:\.\d{1,9}){0,4})(?:[-.]?(a|alpha|b|beta|m|rc)[-.]?(\d{1,4})?)?$/i;
const STAGE: Record<string, number> = { a: 0, alpha: 0, b: 1, beta: 1, m: 2, rc: 3 };
const FINAL = 4;
const LENGTH = 5;

/** A version as something that can be compared, or null. Only plain numbers, with alpha, beta, milestone or rc behind them. */
export function readVersion(text: string): Version | null {
  const m = VERSION.exec(text);
  if (!m?.[1]) return null;
  const parts = m[1].split(".").map(Number);
  return { parts: [...parts, ...Array<number>(LENGTH - parts.length).fill(0)], stage: m[2] ? (STAGE[m[2].toLowerCase()] ?? FINAL) : FINAL, step: Number(m[3] ?? 0), given: parts.length };
}

function order(a: Version, b: Version): number {
  for (let i = 0; i < LENGTH; i += 1) if (a.parts[i] !== b.parts[i]) return (a.parts[i] ?? 0) - (b.parts[i] ?? 0);
  return a.stage - b.stage || a.step - b.step;
}

export type Said = { status: "affected" | "unaffected" | "unknown" | null; end: string | null; itself: boolean };
const CANNOT: Said = { status: null, end: null, itself: false };

function at(entry: Affected, version: Version): Said {
  let said: Said = { status: entry.default, end: null, itself: false };
  for (const row of entry.rows) {
    const low = readVersion(row.from);
    const end = row.before ?? (row.last === "*" ? null : row.last);
    const top = end === null ? null : readVersion(end);
    if (!low || (end !== null && !top)) return CANNOT;
    if (order(low, version) <= 0 && (top === null || (row.before === null ? order(version, top) <= 0 : order(version, top) < 0))) said = { status: row.status, end: row.fixed ?? end, itself: end !== null && row.before === null && row.fixed === null };
  }
  return said;
}

/** What this product line says about this version, and the end of the range that it is in. A null status means that it cannot be compared. */
export function statusOf(entry: Affected, text: string): Said {
  const version = readVersion(text);
  return version && entry.clear ? at(entry, version) : CANNOT;
}

/** True when "6.2" could be 6.2.0 as well as 6.2.9, and the record gives another answer for the one than for the other. */
export function needsMore(entry: Affected, text: string): boolean {
  const version = readVersion(text);
  if (!version || !entry.clear || version.stage !== FINAL) return false;
  const longest = Math.max(0, ...entry.rows.flatMap((r) => [r.from, r.before, r.last]).map((end) => (end ? (readVersion(end)?.given ?? 0) : 0)));
  if (version.given >= longest) return false;
  const last = at(entry, { ...version, parts: version.parts.map((part, i) => (i < version.given ? part : 999_999_999)) });
  return last.status !== at(entry, version).status;
}
