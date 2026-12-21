import { z } from "zod";

export type Suggestion = { label: string; query: string };
export type Theme = { key: string; name: string; hint: string; items: Suggestion[] };

const same = (query: string): Suggestion => ({ label: query, query });

/**
 * Every kind of search the research service understands (backend/sil_explorer/interpret.py):
 * the five subjects, a named product, and a broad look at what changed recently.
 */
export const THEMES: Theme[] = [
  {
    key: "deadlines",
    name: "Wanneer oplossen",
    hint: "Tot wanneer moet een lek zijn opgelost, en is die datum verschoven?",
    items: [{ label: "Verschoven deadlines", query: "nieuwe deadline" }, same("CVE-2023-20867 deadline"), same("CVE-2021-44228 deadline")],
  },
  {
    key: "advies",
    name: "Wat te doen",
    hint: "Wat moet je doen, en is dat advies later aangepast?",
    items: [{ label: "Aangepast advies", query: "nieuw advies" }, same("CVE-2021-44228 advies"), same("CVE-2023-20867 advies")],
  },
  {
    key: "versies",
    name: "Welke versies",
    hint: "Welke versies zijn kwetsbaar volgens elke bron?",
    items: [
      { label: "Aangepaste versies", query: "gewijzigde versies" },
      same("CVE-2021-44228 versies"),
      same("GHSA-jfh8-c2jp-5v3q versies"),
      same("CVE-2024-3094 versies"),
    ],
  },
  {
    key: "ernst",
    name: "Hoe ernstig",
    hint: "Scores, kans op misbruik en het soort fout, per bron naast elkaar.",
    items: [{ label: "Aangepaste ernst", query: "gewijzigde ernst" }, same("CVE-2021-44228 ernst"), same("CVE-2024-3094 ernst"), same("CVE-2022-22965 ernst")],
  },
  {
    key: "status",
    name: "Nog geldig",
    hint: "Ingetrokken, afgewezen of in verband gebracht met gijzelsoftware.",
    items: [{ label: "Ingetrokken meldingen", query: "ingetrokken" }, { label: "Gijzelsoftware", query: "ransomware" }, same("CVE-2021-44228 status")],
  },
  {
    key: "software",
    name: "Veelgebruikte software",
    hint: "Recent aangepaste meldingen over veelgebruikte software.",
    items: ["log4j", "openssl", "xz utils", "spring", "wordpress", "chrome", "kernel"].map(same),
  },
  {
    key: "netwerk",
    name: "Netwerkapparatuur",
    hint: "Recent aangepaste meldingen over apparatuur aan de rand van het netwerk.",
    items: ["ivanti", "fortinet", "citrix", "palo alto", "vmware", "exchange"].map(same),
  },
];

/** What changed recently, without naming anything. */
export const BROAD: Suggestion = { label: "Alles wat recent is aangepast", query: "wat is gewijzigd" };

const SUBJECT_WORDS = ["deadline", "advies", "versies", "ernst", "status"] as const;

/** The subjects a typed number can still be narrowed to: the ones the text does not name yet. */
export function missingSubjects(text: string): string[] {
  const lower = text.toLowerCase();
  return SUBJECT_WORDS.filter((word) => !lower.includes(word));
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
