import type { Finding } from "./sil.schema";

const DATE = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
const TIME = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", hourCycle: "h23", timeZone: "UTC" });

/** A recorded timestamp as a date in UTC; time is shown only when the source gave one. */
export function formatMoment(value: string | null): string | null {
  if (!value) return null;
  const date = new Date(value.length === 10 ? `${value}T00:00:00Z` : value);
  if (Number.isNaN(date.getTime())) return null;
  const hasTime = value.length > 10 && !/T00:00:00(\.0+)?(Z|\+00:00)$/.test(value);
  return hasTime ? `${DATE.format(date)}, ${TIME.format(date)} UTC` : DATE.format(date);
}

const AGE = /^Changed (in the last \d+ days|more than 30 days ago)$/;

/** How old a change was when it was read, from its own dates. Results from before 31 December 2026 can hold "more than 30 days ago" for
 *  a change of a few days old, so the recorded words are never shown as they stand. Mirrors age_text in public.py. */
export function changeAge(c: Pick<Finding["comparisons"][number], "kind" | "freshness" | "panels">): string | null {
  const last = c.panels.at(-1);
  if (c.kind !== "revision" || !c.freshness || !AGE.test(c.freshness) || !last?.effective_at || !last.observed_at) return c.freshness;
  const days = (Date.parse(last.observed_at) - Date.parse(last.effective_at)) / 86_400_000;
  if (Number.isNaN(days)) return c.freshness;
  return days <= 7 ? "Changed in the last 7 days" : days <= 30 ? "Changed in the last 30 days" : "Changed more than 30 days ago";
}

/** Splits two values into shared start, differing middle and shared end. */
export function diffParts(a: string, b: string): { head: string; midA: string; midB: string; tail: string } {
  let start = 0;
  const limit = Math.min(a.length, b.length);
  while (start < limit && a[start] === b[start]) start += 1;
  let end = 0;
  while (end < limit - start && a[a.length - 1 - end] === b[b.length - 1 - end]) end += 1;
  return {
    head: a.slice(0, start),
    midA: a.slice(start, a.length - end),
    midB: b.slice(start, b.length - end),
    tail: a.slice(a.length - end),
  };
}

/** The time of day of a recorded timestamp in UTC, or null when the source gave a date only. */
export function formatTime(value: string | null): string | null {
  if (!value || value.length <= 10 || /T00:00:00(\.0+)?(Z|\+00:00)$/.test(value)) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : TIME.format(date);
}

export type DiffPart = { text: string; kind: "same" | "added" | "removed" };

const WORD_LIMIT = 700;

/**
 * What changed between two texts, word by word: the words only the earlier text has, the words only the later
 * text has and what they share. Texts too long to compare word by word are split at their common start and end.
 */
export function wordDiff(before: string, after: string): DiffPart[] {
  // A word keeps the space after it, so a changed phrase stays one passage instead of word, space, word.
  const a = before.match(/\S+\s*|\s+/g) ?? [];
  const b = after.match(/\S+\s*|\s+/g) ?? [];
  if (a.length > WORD_LIMIT || b.length > WORD_LIMIT) {
    const parts = diffParts(before, after);
    const out: DiffPart[] = [];
    if (parts.head) out.push({ text: parts.head, kind: "same" });
    if (parts.midA) out.push({ text: parts.midA, kind: "removed" });
    if (parts.midB) out.push({ text: parts.midB, kind: "added" });
    if (parts.tail) out.push({ text: parts.tail, kind: "same" });
    return out;
  }
  const width = b.length + 1;
  const table = new Uint16Array((a.length + 1) * width);
  for (let i = a.length - 1; i >= 0; i -= 1) {
    for (let j = b.length - 1; j >= 0; j -= 1) {
      table[i * width + j] = a[i] === b[j] ? (table[(i + 1) * width + j + 1] ?? 0) + 1 : Math.max(table[(i + 1) * width + j] ?? 0, table[i * width + j + 1] ?? 0);
    }
  }
  const out: DiffPart[] = [];
  const push = (text: string, kind: DiffPart["kind"]) => {
    const last = out.at(-1);
    if (last && last.kind === kind) last.text += text;
    else out.push({ text, kind });
  };
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const left = a[i] ?? "";
    const right = b[j] ?? "";
    if (left === right) {
      push(left, "same");
      i += 1;
      j += 1;
    } else if ((table[(i + 1) * width + j] ?? 0) >= (table[i * width + j + 1] ?? 0)) {
      push(left, "removed");
      i += 1;
    } else {
      push(right, "added");
      j += 1;
    }
  }
  while (i < a.length) push(a[(i += 1) - 1] ?? "", "removed");
  while (j < b.length) push(b[(j += 1) - 1] ?? "", "added");
  return out;
}

/**
 * The role of one side of a comparison. "Later" is only said of a later version of the same record.
 * In a documented hand-over the publisher's own site is the primary source; the receiving side is downstream.
 */
export function panelLabel(kind: string, role: string, index: number, channel = ""): string {
  if (kind === "lineage") return role === "source" ? (channel === "kev-feed" ? "Primary source" : "Upstream source") : "Downstream";
  if (kind === "revision") return role === "earlier" ? "Earlier version" : "Later version";
  return `Source ${String.fromCharCode(65 + index)}`;
}

const LOCAL = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

/** A moment in the viewer's own time zone. Client-rendered lists only: the server's zone differs. */
export function formatLocal(value: string | null): string | null {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : LOCAL.format(date);
}

const CVE = /\bCVE-\d{4}-\d{4,7}\b/gi;
const GHSA = /\bGHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\b/gi;

/** Plain signs for what a phone, a document or another keyboard made of them. Mirrors PLAIN in interpret.py. */
export const plainSigns = (typed: string): string => typed
  .replace(/[\u2010-\u2015\u2212\uFE58\uFE63]/g, "-")
  .replace(/[\uFF01-\uFF5E]/g, (sign) => String.fromCharCode(sign.charCodeAt(0) - 0xfee0))
  .replace(/\u00AD|\u200B|\u200C|\u200D|\u2060|\uFEFF/g, "");

/**
 * Identifiers a text names, as a hint while typing. The research service decides for itself
 * (backend/sil_explorer/interpret.py); it examines at most three.
 */
export function findIdentifiers(typed: string): { used: string[]; dropped: string[] } {
  const text = plainSigns(typed)
    .replace(/\bCVE[\s_:-]*((?:19|20)\d{2})[\s_-]*(\d{4,7})\b/gi, "CVE-$1-$2")
    .replace(/(?<![\w.-])((?:19|20)\d{2})-(\d{4,7})(?![\w-])/g, "CVE-$1-$2")
    .replace(/\bGHSA((?:[\s_-]+[23456789cfghjmpqrvwx]{4}){3})\b/gi, (_, tail: string) => `GHSA-${(tail.toLowerCase().match(/[0-9a-z]{4}/g) ?? []).join("-")}`);
  const cves = [...new Set((text.match(CVE) ?? []).map((m) => m.toUpperCase()))].toSorted();
  const ghsas = [...new Set((text.match(GHSA) ?? []).map((m) => `GHSA${m.slice(4).toLowerCase()}`))].toSorted();
  const all = [...cves, ...ghsas];
  return { used: all.slice(0, 3), dropped: all.slice(3) };
}

/** The answer as separate sentences. A full stop inside a quoted source value does not end one. */
export function answerSentences(answer: string): string[] {
  const out: string[] = [];
  let start = 0;
  for (const match of answer.matchAll(/[.?!]”? (?=[“A-ZÀ-Ý0-9])/g)) {
    const end = match.index + match[0].length - 1;
    const part = answer.slice(start, end);
    if ((part.match(/“/g) ?? []).length !== (part.match(/”/g) ?? []).length) continue;
    out.push(part);
    start = end + 1;
  }
  const rest = answer.slice(start).trim();
  return rest ? [...out, rest] : out;
}

export type Verdict = "different" | "changed" | "equal" | "side_by_side" | "none";

/**
 * What the comparisons that belong to the question show. Changes outside the question are
 * counted apart, so the headline never claims a change the question was not about.
 */
export function verdict(comparisons: readonly { relevant: boolean; result: string }[]): { kind: Verdict; aside: number } {
  const asked = comparisons.filter((c) => c.relevant);
  const has = (...results: string[]) => asked.some((c) => results.includes(c.result));
  const kind: Verdict = has("different", "earlier_value_shown", "both_values_shown")
    ? "different"
    : has("changed")
      ? "changed"
      : has("equal")
        ? "equal"
        : asked.length > 0
          ? "side_by_side"
          : "none";
  const aside = comparisons.filter((c) => !c.relevant && (c.result === "changed" || c.result === "different")).length;
  return { kind, aside };
}

// The word that makes the research service look at one field, per field key it reports (backend/sil_explorer/interpret.py).
const FIELD_WORD: Record<string, { word: string; label: string }> = {
  deadline: { word: "due date", label: "Remediation due date of" },
  severity: { word: "severity", label: "Severity of" },
  versions: { word: "affected versions", label: "Affected versions of" },
  instruction: { word: "required action", label: "Required action for" },
  status: { word: "status", label: "Status of" },
  exploited: { word: "exploited now", label: "" },
};
// The field a focus label stands for. Results kept from before the switch to English still carry Dutch labels.
const LABEL_FIELD: Record<string, string> = {
  "remediation due date": "deadline", "required action": "instruction", "affected versions": "versions", severity: "severity", status: "status", "listed as exploited by CISA": "exploited",
  "de hersteltermijn": "deadline", "de deadline": "deadline", "de ernst": "severity", "getroffen versies": "versions", "kwetsbare versies": "versions",
  "de maatregelen": "instruction", "wat je moet doen": "instruction", "de status": "status",
};
// The word that makes the research service recognise a publication, per name it reports.
const PUBLISHER_WORD: Record<string, string> = {
  "CISA KEV": "cisa",
  NVD: "nvd",
  "CVE Program": "cve program",
  "GitHub Advisory Database": "github advisory",
  "GitHub issues": "github issues",
  "GitHub-meldingen": "github issues",
  "OSV.dev": "osv",
  "FIRST EPSS": "first epss",
  "CISA ICS": "cisa ics",
  EUVD: "euvd",
  "Microsoft MSRC": "msrc",
  "Red Hat": "red hat",
  Ubuntu: "ubuntu",
  SUSE: "suse",
  "Exploit-DB": "exploit-db",
  Metasploit: "metasploit",
};

type AskedScope = Pick<Finding["scope"], "identifiers" | "focus" | "keywords"> & { fields?: readonly string[]; publishers?: readonly string[]; directed?: boolean; window_days?: number | null; window_hours?: number | undefined };

function askedFields(scope: Pick<AskedScope, "focus" | "fields">): string[] {
  const keys = scope.fields && scope.fields.length > 0 ? scope.fields : scope.focus.map((label) => LABEL_FIELD[label] ?? "");
  return keys.filter((key) => key in FIELD_WORD);
}

/** The period a check looked back, in words; empty for the usual 30 days. */
export function periodText(scope: { window_days?: number | null; window_hours?: number | undefined }): string {
  if (scope.window_hours) return `last ${scope.window_hours} hour${scope.window_hours === 1 ? "" : "s"}`;
  return scope.window_days && scope.window_days !== 30 ? `last ${scope.window_days} day${scope.window_days === 1 ? "" : "s"}` : "";
}

/**
 * A search that asks the same thing again, built from what the service understood: the record, the field,
 * the publications in their order and the period. The question itself is not kept.
 */
export function scopeQuery(scope: AskedScope): string {
  const words = askedFields(scope).map((key) => FIELD_WORD[key]?.word ?? "");
  const named = (scope.publishers ?? []).map((name) => PUBLISHER_WORD[name]).filter((word): word is string => Boolean(word));
  const publishers = named.join(scope.directed ? " -> " : " ");
  const period = periodText(scope);
  return [...scope.identifiers, ...scope.keywords, ...words, publishers, period].filter((part) => part !== "").join(" ");
}

/** How far a Discovery looks back, in days. Presets remain available alongside hourly selection. */
export const DISCOVERY_DAYS = [0.5, 3, 7, 30] as const;
export const DISCOVERY_WINDOWS = [...Array.from({ length: 24 }, (_, i) => (i + 1) / 24), 3, 7, 30];
export type DiscoveryDays = (typeof DISCOVERY_WINDOWS)[number];
export type Repeat = { question: string; inquiryDays?: DiscoveryDays; nuggets?: { cve: string | null } };

/**
 * What starts the same check again. An Agent Discovery run has no query text, only its window: rebuilding a text
 * from it would start an ordinary topic search instead. Null when nothing can be repeated.
 */
export function repeatRun(scope: AskedScope & { mode?: string }): Repeat | null {
  if (scope.mode === "nuggets") return { question: "", nuggets: { cve: scope.identifiers[0] ?? null } };
  if (scope.mode === "inquiry") {
    const days = DISCOVERY_WINDOWS.find((n) => scope.window_hours !== undefined ? scope.window_days === 1 && n < 1 && n * 24 === scope.window_hours : n >= 1 && n === scope.window_days);
    return days ? { question: "", inquiryDays: days } : null;
  }
  const question = scopeQuery(scope);
  return question === "" ? null : { question };
}

const CASE_CODE = /^(SIL|TRACE|STUDY)[\s\u2010-\u2015-]*(\d{1,3})$/i;

/** A dossier code typed as a search ("sil 1", "TRACE‑001"), in the dossier's own spelling; null for anything else. */
export function dossierCode(typed: string): string | null {
  const match = CASE_CODE.exec(typed.trim());
  return match ? `${(match[1] ?? "").toUpperCase()}-${(match[2] ?? "").padStart(3, "0")}` : null;
}

type LeadScope = Pick<Finding["scope"], "identifiers" | "focus" | "examined_records"> & { fields?: readonly string[]; mode?: string; records?: readonly string[] };

/**
 * Searches that follow from a result: fields not asked about yet, and other IDs of the same subject. For a named
 * advisory only its own aliases are offered; records it merely links to are not, so a deeper search stays on the subject.
 */
export function followUps(scope: LeadScope): { label: string; query: string }[] {
  const { identifiers, examined_records: examined } = scope;
  const asked = askedFields(scope);
  const own = new Set(scope.records ?? []);
  const others = examined
    .filter((record) => !identifiers.includes(record) && findIdentifiers(record).used.length > 0)
    .filter((record) => scope.mode !== "identifier" || own.has(record))
    .slice(0, 4)
    .map((record) => ({ label: `Also covered: ${record}`, query: record }));
  const subjects = identifiers
    .slice(0, 2)
    .flatMap((id) =>
      Object.entries(FIELD_WORD)
        .filter(([key]) => key !== "exploited" && !asked.includes(key))
        .map(([, field]) => ({ label: `${field.label} ${id}`, query: `${id} ${field.word}` })),
    )
    .slice(0, 5);
  return [...subjects, ...others];
}

/** The questions the research itself left open. Each gets a search, unless that search is the one just done. */
export function openLeads(finding: { open_questions: Finding["open_questions"]; scope: AskedScope }): { text: string; query: string | null }[] {
  const used = new Set([scopeQuery(finding.scope)]);
  return finding.open_questions.map((question) => {
    const query = question.subject ? `${question.record} ${FIELD_WORD[question.subject]?.word ?? ""}`.trim() : question.record;
    const fresh = !used.has(query);
    used.add(query);
    return { text: question.text, query: fresh ? query : null };
  });
}

export function elapsed(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}
