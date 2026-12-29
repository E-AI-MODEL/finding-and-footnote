// What can happen, in lines to show or to pass on. The facts come from backend/sil_explorer/effects.py; this only puts them in sentences.
// What the record says about itself and what a kind of weakness can lead to in general stay two lines: the second is no statement about this product.
import type { Finding } from "./sil.schema";

export type Effect = NonNullable<Finding["effects"]>[number];

const either = (items: readonly string[]) => (items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} or ${items.at(-1) ?? ""}`);
const SHOWN = 3;

/** One sentence for every kind that the record names, with each effect once. */
export const kindText = (kinds: Effect["kinds"]): string | null => (kinds.length === 0 ? null : `In general, ${kinds.length === 1 ? "this kind" : "these kinds"} of weakness can let somebody ${either([...new Set(kinds.flatMap((k) => k.can))])}.`);

/** The products that the record counts as affected. It never says who uses them. */
export function productText(e: Effect, most = SHOWN): string | null {
  if (e.products.length === 0) return null;
  const rest = e.product_count - Math.min(most, e.products.length);
  return `${e.products.slice(0, most).join(", ")}${rest > 0 ? ` and ${rest} more` : ""}`;
}

export const effectLines = (e: Effect): string[] => [e.says, kindText(e.kinds)].filter((line) => line !== null);

export const effectRows = (e: Effect | null | undefined): [label: string, text: string, sources?: { publisher: string; url: string }[]][] => {
  if (!e) return [];
  const products = productText(e, e.products.length);
  return [["What can happen", effectLines(e).join(" "), e.kinds.map((k) => ({ publisher: `CWE list, ${k.id}`, url: k.url }))], ...(products ? [["Affected products", products] satisfies [string, string]] : [])];
};

export const effectOf = (finding: Partial<Pick<Finding, "effects" | "fixes">>, record: string | null): Effect | null =>
  (record && (finding.effects?.find((e) => e.record === record) ?? finding.fixes?.find((n) => n.effect?.record === record)?.effect)) || null;
