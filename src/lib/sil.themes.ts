import { z } from "zod";

export type Suggestion = { label: string; query: string };

/** Checks that need no CVE number. Every query is one the research service understands (backend/sil_explorer/interpret.py). */
export const TOPICS: readonly Suggestion[] = [
  { label: "Exploited now", query: "exploited now" },
  { label: "Known ransomware use", query: "ransomware" },
  { label: "Changed due dates", query: "changed due date" },
  { label: "Changed severity", query: "changed severity" },
  { label: "Changed versions", query: "changed affected versions" },
  { label: "Changed required actions", query: "changed required action" },
  { label: "Withdrawn or rejected", query: "withdrawn rejected" },
  { label: "All recent changes", query: "what changed" },
];

const SUBJECTS: Suggestion[] = [
  { label: "Remediation due date", query: "due date" },
  { label: "Required action", query: "required action" },
  { label: "Affected versions", query: "affected versions" },
  { label: "Severity", query: "severity" },
  { label: "Status", query: "status" },
];

/** The subjects a typed number can still be narrowed to: the ones the text does not name yet. */
export function missingSubjects(text: string): Suggestion[] {
  const lower = text.toLowerCase();
  return SUBJECTS.filter((subject) => !lower.includes(subject.query));
}

const kevSchema = z.object({
  vulnerabilities: z.array(
    z.object({
      cveID: z.string().regex(/^CVE-\d{4}-\d{4,7}$/),
      vendorProject: z.string().max(120),
      product: z.string().max(200),
      dateAdded: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
    }),
  ),
});

export const trendingSchema = z.array(
  z.strictObject({ cve: z.string().regex(/^CVE-\d{4}-\d{4,7}$/), name: z.string().max(330), added: z.string().regex(/^\d{4}-\d{2}-\d{2}$/) }),
).max(12);
export type Trending = z.infer<typeof trendingSchema>;

const cveId = z.string().regex(/^CVE-\d{4}-\d{4,7}$/);
const deltaSchema = z.object({
  fetchTime: z.string().max(40),
  new: z.array(z.object({ cveId })),
  updated: z.array(z.object({ cveId })),
});
export const newestSchema = z.strictObject({
  /** Whether these identifiers are new or were changed in the last update of the CVE Program. */
  kind: z.enum(["new", "updated"]),
  at: z.string().max(40),
  total: z.number().int().nonnegative(),
  items: z.array(z.strictObject({ cve: cveId, title: z.string().max(160).nullable() })).max(6),
});
export type Newest = z.infer<typeof newestSchema>;

/** The identifiers in the CVE Program's last update: the new ones, or the changed ones when there are none. */
export function newestCves(doc: unknown, count: number): { kind: Newest["kind"]; at: string; total: number; ids: string[] } | null {
  const parsed = deltaSchema.safeParse(doc);
  if (!parsed.success) return null;
  const kind = parsed.data.new.length > 0 ? "new" : "updated";
  const ids = [...new Set(parsed.data[kind].map((entry) => entry.cveId))];
  return { kind, at: parsed.data.fetchTime, total: ids.length, ids: ids.slice(0, count) };
}

/** Where the CVE Program keeps one record. Built from a checked identifier, never from an address in the file. */
export function cveRecordUrl(cve: string): string {
  const [, year = "", number = ""] = cve.split("-");
  return `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/${year}/${number.slice(0, -3)}xxx/${cve}.json`;
}

const recordSchema = z.object({ containers: z.object({ cna: z.object({
  title: z.string().optional(),
  affected: z.array(z.object({ vendor: z.string().optional(), product: z.string().optional() })).optional(),
}) }) });

/** A short name for a CVE record: its own title, else the product it names. */
export function cveTitle(doc: unknown): string | null {
  const parsed = recordSchema.safeParse(doc);
  if (!parsed.success) return null;
  const { title, affected } = parsed.data.containers.cna;
  const product = affected?.[0];
  const text = (title ?? [product?.vendor, product?.product].filter((v) => v && v !== "n/a").join(" ")).replaceAll(/\s+/g, " ").trim();
  return text === "" ? null : text.length > 140 ? `${text.slice(0, 139)}…` : text;
}

/** The newest entries of the CISA list of exploited vulnerabilities, one per product. Null when the file is not that list. */
export function newestKev(doc: unknown, count: number): Trending | null {
  const parsed = kevSchema.safeParse(doc);
  if (!parsed.success) return null;
  const seen = new Set<string>();
  const out: Trending = [];
  for (const entry of parsed.data.vulnerabilities.toSorted((a, b) => b.dateAdded.localeCompare(a.dateAdded) || b.cveID.localeCompare(a.cveID))) {
    const product = entry.product.startsWith(entry.vendorProject) ? entry.product : `${entry.vendorProject} ${entry.product}`;
    if (seen.has(product)) continue;
    seen.add(product);
    out.push({ cve: entry.cveID, name: product, added: entry.dateAdded });
    if (out.length === count) break;
  }
  return out;
}
