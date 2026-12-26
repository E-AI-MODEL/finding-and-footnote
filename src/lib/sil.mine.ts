// Which news is about the visitor's own software, and what the record says about the version that they run. All of it happens on the device.
import type { News } from "./sil.news";
import type { Remembered } from "./sil.remember";
import { needsMore, statusOf, type Affected } from "./sil.versions";

type Software = Remembered["software"];
export type Package = Remembered["packages"]["list"][number];
type Kept = Pick<Remembered, "software" | "packages">;

/** affected: the record lists this version. other: it lists other versions. digits: more of the number is needed. wide: the name is
 *  a maker or a whole platform. unclear: the record gives no versions that can be compared. ask: no version was given. */
export type Answer = "affected" | "other" | "digits" | "wide" | "unclear" | "ask";
export type Match = { name: string; version: string | null; packed: boolean; answer: Answer; record: string; product: string; end: string | null; itself: boolean; denied: boolean };

export const words = (text: string) => text.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [];
const norm = (text: string) => words(text).join("");

/** Every word of the name stands in this text, or the text holds it as one word ("Node.js" and "nodejs"). */
const holds = (text: string, wanted: string[]) => {
  const had = new Set(words(text));
  return wanted.length > 0 && (wanted.every((w) => had.has(w)) || had.has(wanted.join("")));
};

/** The product lines that a name points at. A maker alone, or the program that a plugin is a part of, points at none. */
function linesFor(n: News, name: string): Affected[] {
  const wanted = words(name);
  return (n.affected ?? []).filter((line) => {
    const own = line.product.split(/\s+for\s+/i)[0] ?? line.product;      // "Zoom Client for Windows" is not Windows
    if (!holds(`${line.maker ?? ""} ${own} ${line.package ?? ""}`, wanted)) return false;
    const maker = new Set(words(line.maker ?? ""));
    return !wanted.every((w) => maker.has(w)) || words(own).every((w) => maker.has(w));
  });
}

function read(lines: Affected[], name: string, version: string | null, packed: boolean, n: News): Match {
  const base = { name, version, packed, record: lines[0]?.record ?? n.record, product: lines[0]?.product ?? name, end: null, itself: false, denied: false };
  if (lines.length === 0) return { ...base, product: n.affected?.[0]?.product ?? n.use ?? "one product", answer: "wide" };
  if (version === null) return { ...base, answer: lines.some((line) => line.clear) ? "ask" : "unclear" };
  const said = lines.map((line) => ({ line, more: needsMore(line, version), ...statusOf(line, version) }));
  const more = said.find((s) => s.more);
  const hit = said.find((s) => s.status === "affected" && !s.more);
  if (hit) return { ...base, answer: "affected", record: hit.line.record, product: hit.line.product, end: hit.end, itself: hit.itself };
  if (more) return { ...base, answer: "digits", record: more.line.record, product: more.line.product };
  if (said.some((s) => s.status === null)) return { ...base, answer: "unclear" };
  return { ...base, answer: "other", denied: said.every((s) => s.status === "unaffected") };
}

const listed = new WeakMap<Package[], Map<string, Package[]>>();
function byName(packages: Package[]): Map<string, Package[]> {
  let names = listed.get(packages);
  if (!names) {
    names = new Map();
    for (const p of packages) names.set(norm(p.name), [...(names.get(norm(p.name)) ?? []), p]);
    listed.set(packages, names);
  }
  return names;
}

/** Packages need their whole name, and the same registry when both are known: a short name such as "core" is in too many others. */
function packagesIn(n: News, packages: Package[]): Match[] {
  if (packages.length === 0) return [];
  const names = byName(packages);
  const lines = new Map<Package, Affected[]>();
  for (const line of n.affected ?? [])
    for (const name of new Set([line.package, line.product, `${line.maker ?? ""} ${line.product}`].flatMap((text) => (text ? [norm(text)] : []))))
      for (const p of names.get(name) ?? []) if (!p.from || !line.registry || p.from === line.registry) lines.set(p, [...new Set([...(lines.get(p) ?? []), line])]);
  return [...lines].map(([p, found]) => read(found, p.name, p.version, true, n));
}

/** What in this news is about the visitor's own software. Empty when nothing is. */
export function matchesIn(n: News, { software, packages }: Kept): Match[] {
  const named = software.filter((s: Software[number]) => s.on && (n.names ?? []).some((text) => holds(text, words(s.name))));
  return [...named.map((s) => read(linesFor(n, s.name), s.name, s.version ?? null, false, n)), ...packagesIn(n, packages.list)];
}

const PLACE: Record<Answer, number> = { affected: 0, digits: 1, ask: 1, wide: 1, unclear: 1, other: 2 };
/** The news in which the visitor's own version is listed first, the news about other versions last. */
export const placeOf = (matches: Match[]): number => Math.min(...matches.map((m) => PLACE[m.answer]));

/** What the record says, in one line. It repeats the record and does not promise that a version is safe. */
export function answerText(m: Match): string {
  switch (m.answer) {
    case "affected":
      return `${m.record} lists ${m.version} as affected${/ on (?:Android|iOS|Windows|macOS|Mac|Linux|ChromeOS)(?:$|,| and )/.test(m.product) ? `, for ${m.product} only` : ""}. ${m.end && !m.itself ? `The first version without this problem is ${m.end}.` : `It names no fixed version${m.end ? ` after ${m.end}` : ""}.`}`;
    case "other":
      return m.denied ? `${m.record} says that ${m.version} is not affected.` : `${m.record} does not list ${m.version} as affected.`;
    case "digits":
      return `That depends on the rest of the number. Type all of it, such as ${m.version}.0.`;
    case "wide":
      return `This news is about ${m.product}. The version of ${m.name} does not answer that.`;
    case "unclear":
      return m.version === null ? "" : `The versions in ${m.record} can’t be compared with ${m.version}. Check what the maker says.`;
    default:
      return "";
  }
}
