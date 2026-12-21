import { z } from "zod";

export type Suggestion = { label: string; query: string };
/** sources: the publishers a search in this theme starts from, as the research service plans it (backend/sil_explorer/pipeline.py). */
export type Theme = { key: string; name: string; hint: string; sources: string[]; items: Suggestion[] };

const same = (query: string): Suggestion => ({ label: query, query });

/**
 * Every kind of search the research service understands (backend/sil_explorer/interpret.py):
 * the five subjects, a named product, and a broad look at what changed recently.
 */
export const THEMES: Theme[] = [
  {
    key: "deadlines",
    name: "Remediation due dates",
    hint: "The date by which a vulnerability must be remediated, and whether that date changed.",
    sources: ["CISA KEV", "NVD", "public GitHub issues"],
    items: [{ label: "Changed due dates", query: "changed due date" }, same("CVE-2023-20867 due date"), same("CVE-2021-44228 due date")],
  },
  {
    key: "action",
    name: "Required action",
    hint: "The required action, and whether it was changed later.",
    sources: ["CISA KEV", "NVD"],
    items: [{ label: "Changed required actions", query: "changed required action" }, same("CVE-2021-44228 required action"), same("CVE-2023-20867 required action")],
  },
  {
    key: "versions",
    name: "Affected versions",
    hint: "Which versions each source lists as affected, and where it is fixed.",
    sources: ["CVE Program", "NVD", "GitHub Advisory Database", "OSV.dev"],
    items: [
      { label: "Changed version data", query: "changed affected versions" },
      same("CVE-2021-44228 affected versions"),
      same("GHSA-jfh8-c2jp-5v3q affected versions"),
      same("CVE-2024-3094 affected versions"),
    ],
  },
  {
    key: "severity",
    name: "Severity",
    hint: "CVSS, exploit probability (EPSS) and weakness type (CWE), per source.",
    sources: ["CVE Program", "NVD", "GitHub Advisory Database", "FIRST EPSS"],
    items: [
      { label: "Changed severity", query: "changed severity" },
      { label: "CVSS", query: "cvss" },
      { label: "EPSS score", query: "epss" },
      { label: "Weakness (CWE)", query: "cwe" },
      same("CVE-2021-44228 severity"),
      same("CVE-2024-3094 severity"),
      same("CVE-2022-22965 severity"),
    ],
  },
  {
    key: "status",
    name: "Withdrawn and rejected",
    hint: "Advisories that were withdrawn or rejected, or whose status changed.",
    sources: ["CVE Program", "NVD", "GitHub Advisory Database", "OSV.dev", "CISA KEV"],
    items: [{ label: "Withdrawn advisories", query: "withdrawn" }, { label: "Rejected records", query: "rejected" }, same("CVE-2021-44228 status")],
  },
  {
    key: "software",
    name: "Software and packages",
    hint: "Records for one product or package only. A package URL such as pkg:npm/axios also searches GitHub advisories for that package.",
    sources: ["NVD", "GitHub Advisory Database"],
    items: ["log4j", "openssl", "xz utils", "pkg:npm/axios", "wordpress", "chrome", "kernel"].map(same),
  },
  {
    key: "network",
    name: "Network and VPN",
    hint: "Records for one firewall, VPN or mail product only.",
    sources: ["NVD"],
    items: ["ivanti", "fortinet", "citrix", "palo alto", "mitel micollab", "exchange"].map(same),
  },
];

/** What changed recently, without naming anything. */
export const BROAD: Suggestion = { label: "All recent changes", query: "what changed" };

/** Entries linked to ransomware campaigns. */
export const RANSOMWARE: Suggestion = { label: "Known ransomware use", query: "ransomware" };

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
