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
    name: "Hersteltermijnen",
    hint: "De uiterste datum waarop een kwetsbaarheid verholpen moet zijn, en of die datum is gewijzigd.",
    sources: ["CISA KEV", "NVD", "openbare GitHub-meldingen"],
    items: [{ label: "Gewijzigde hersteltermijnen", query: "nieuwe deadline" }, same("CVE-2023-20867 deadline"), same("CVE-2021-44228 deadline")],
  },
  {
    key: "advies",
    name: "Maatregelen",
    hint: "De voorgeschreven maatregelen, en of die later zijn gewijzigd.",
    sources: ["CISA KEV", "NVD"],
    items: [{ label: "Gewijzigde maatregelen", query: "nieuw advies" }, same("CVE-2021-44228 advies"), same("CVE-2023-20867 advies")],
  },
  {
    key: "versies",
    name: "Getroffen versies",
    hint: "Welke versies volgens elke bron kwetsbaar zijn en in welke versie het is verholpen.",
    sources: ["CVE Program", "NVD", "GitHub Advisory Database", "OSV.dev"],
    items: [
      { label: "Gewijzigde versiegegevens", query: "gewijzigde versies" },
      same("CVE-2021-44228 versies"),
      same("GHSA-jfh8-c2jp-5v3q versies"),
      same("CVE-2024-3094 versies"),
    ],
  },
  {
    key: "ernst",
    name: "Ernst",
    hint: "CVSS-score, kans op misbruik (EPSS) en type zwakte (CWE), per bron naast elkaar.",
    sources: ["CVE Program", "NVD", "GitHub Advisory Database", "FIRST EPSS"],
    items: [
      { label: "Gewijzigde ernstscores", query: "gewijzigde ernst" },
      { label: "CVSS-score", query: "cvss" },
      { label: "EPSS-score", query: "epss" },
      { label: "Soort fout (CWE)", query: "cwe" },
      same("CVE-2021-44228 ernst"),
      same("CVE-2024-3094 ernst"),
      same("CVE-2022-22965 ernst"),
    ],
  },
  {
    key: "status",
    name: "Ingetrokken en afgewezen",
    hint: "Meldingen die zijn ingetrokken of afgewezen, of waarvan de status is gewijzigd.",
    sources: ["CVE Program", "NVD", "GitHub Advisory Database", "OSV.dev", "CISA KEV"],
    items: [{ label: "Ingetrokken meldingen", query: "ingetrokken" }, { label: "Afgewezen meldingen", query: "afgewezen" }, same("CVE-2021-44228 status")],
  },
  {
    key: "software",
    name: "Software en bibliotheken",
    hint: "Recent gewijzigde meldingen over veelgebruikte software en softwarebibliotheken.",
    sources: ["NVD"],
    items: ["log4j", "openssl", "xz utils", "spring", "wordpress", "chrome", "kernel"].map(same),
  },
  {
    key: "netwerk",
    name: "Netwerk en VPN",
    hint: "Recent gewijzigde meldingen over firewalls, VPN-oplossingen en mailservers.",
    sources: ["NVD"],
    items: ["ivanti", "fortinet", "citrix", "palo alto", "vmware", "exchange"].map(same),
  },
];

/** What changed recently, without naming anything. */
export const BROAD: Suggestion = { label: "Alle recente wijzigingen", query: "wat is gewijzigd" };

/** Entries linked to ransomware campaigns. */
export const RANSOMWARE: Suggestion = { label: "Gebruikt bij ransomware", query: "ransomware" };

const SUBJECTS: Suggestion[] = [
  { label: "Hersteltermijn", query: "deadline" },
  { label: "Maatregelen", query: "advies" },
  { label: "Getroffen versies", query: "versies" },
  { label: "Ernst", query: "ernst" },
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
