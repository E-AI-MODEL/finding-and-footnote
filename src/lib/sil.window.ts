import { z } from "zod";
import type { News } from "./sil.news";

const sectors: [string, RegExp][] = [
  [
    "Education",
    /\b(schools?|education|universit(?:y|ies)|learning management|student information)\b/i,
  ],
  ["Healthcare", /\b(hospitals?|healthcare|medical|patient records?)\b/i],
  ["Government", /\b(government|municipal|public sector)\b/i],
  ["Finance", /\b(banking|financial services|banks?)\b/i],
  ["Energy", /\b(electric utilities|power grid|oil and gas|power plants?)\b/i],
  ["Transportation", /\b(airlines?|railway|transportation)\b/i],
  ["Manufacturing", /\b(manufacturing|factories|production line)\b/i],
  ["Technology", /\b(software development|technology sector|IT services)\b/i],
  ["Telecom", /\b(telecom|telecommunications)\b/i],
  ["Retail", /\b(retail|e-commerce|online stores?|point of sale)\b/i],
  ["Critical infrastructure", /\bcritical infrastructure\b/i],
];
const topics: [string, RegExp][] = [
  ["AI", /\b(artificial intelligence|machine learning|LLM|AI)\b/i],
  ["Cloud", /\b(cloud|saas)\b/i],
  ["Identity", /\b(identity|credentials?|authentication|authorization|SSO)\b/i],
  ["Privacy", /\b(personal data|privacy|data leak)\b/i],
  ["Ransomware", /\bransomware\b/i],
  ["Supply chain", /\b(supply chain|package manager|dependencies)\b/i],
  ["Networks", /\b(networks?|firewall|router|vpn)\b/i],
  ["Mobile", /\b(mobile|smartphone|tablet)\b/i],
  ["Industrial", /\b(industrial|SCADA|PLC)\b/i],
];
export const sectorNames = sectors.map(([name]) => name).concat("Unclassified");
const kinds = {
  withdrawn: "Withdrawals",
  incomplete: "Incomplete fixes",
  now_affected: "Affected versions",
  attacked: "Exploitation",
  fresh: "New records",
};
export const dimensions = ["Sector", "Topic", "Product"] as const;
export type Dimension = (typeof dimensions)[number];
export function facets(n: News) {
  const text = [
    n.what,
    n.title,
    n.happened,
    n.use,
    ...(n.names ?? []),
    ...n.steps.map((s) => s.text),
  ].join(" ");
  const hits = (rules: typeof sectors) =>
    rules.flatMap(([label, re]) => (re.test(text) ? [label] : []));
  const mentions = hits(sectors);
  const names = [
    ...new Set(
      [n.use, ...(n.affected ?? []).map((r) => r.product), ...(n.names ?? [])].filter(
        (v): v is string => Boolean(v),
      ),
    ),
  ];
  return {
    Sector: mentions.length ? mentions : ["Unclassified"],
    Topic: [kinds[n.kind], ...hits(topics)],
    Product: names.length ? names : ["Unclassified"],
  };
}
const tags = z.array(z.string().max(200)).max(100);
export const viewSchema = z.object({
  Sector: tags,
  Topic: tags,
  Product: tags,
  hours: z.number().int().min(0).max(720),
  offset: z.number().int().min(0).max(720),
  compare: z.boolean(),
});
export type View = z.infer<typeof viewSchema>;
export const clearView: View = {
  Sector: [],
  Topic: [],
  Product: [],
  hours: 0,
  offset: 0,
  compare: false,
};
export function eventTime(n: News) {
  const at = (n.kind === "fresh" || n.kind === "attacked" ? n.steps[0] : n.steps.at(-1))?.at ?? "";
  return /^\d{4}-\d\d-\d\dT\d\d:\d\d.*(?:Z|[+-]\d\d:\d\d)$/.test(at) ? Date.parse(at) : NaN;
}
export function selectNews(news: News[], v: View, now: number) {
  const matched = new Set(
    news.filter((n) => {
      const f = facets(n);
      return dimensions.every((k) => !v[k].length || v[k].some((t) => f[k].includes(t)));
    }),
  );
  const end = now - v.offset * 3600000,
    start = end - v.hours * 3600000;
  const range = (a: number, b: number) =>
    news.filter((n) => matched.has(n) && eventTime(n) > a && eventTime(n) <= b);
  return {
    items: v.hours ? range(start, end) : [...matched],
    previous: v.compare ? range(start - v.hours * 3600000, start) : [],
    undated: [...matched].filter((n) => !Number.isFinite(eventTime(n))).length,
    start,
    end,
  };
}
