// The cards of every function, each made from what its page shows. Nothing is added: the texts are those of the result.
import { ALWAYS, type Brief } from "./sil.brief";
import { SITE, type Card } from "./sil.card";
import { effectOf, effectRows, type Effect } from "./sil.effect";
import { formatMoment } from "./sil.format";
import { chainOf, goldKind, isSilent, stationState, type Chain, type Gold, shortGold } from "./sil.gold";
import { readable } from "./sil.readable";
import { resultText } from "./sil.report";
import { DECIDE, LEVELS, newsDay, newsRows, type News } from "./sil.news";
import type { OutcomeRow } from "./sil.outcome";
import { plainQuestion } from "./sil.plain";
import type { Comparison, Finding } from "./sil.schema";
import { onlyCve } from "./sil.start";
import { STORY_LIMIT, stepTime, type Story } from "./sil.story";
import { fieldLabel, isDigest, publisherName } from "./sil.summary";
import { EXAMPLE, fromLog, STAGE, STATE, traceOutcome, type AgentTrace, type TraceQuestion, type TraceStep } from "./sil.trace";
import { chainTrail, COMPARES, pairTrail, projectTrail, type Trail } from "./sil.trail";

type Question = NonNullable<Finding["inquiry"]>["inquiries"][number];

const ID = /^(?:CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})$/;
const known = (record: string | null): string | null => (record && ID.test(record) ? record : null);
/** Where anybody can start the same check. A result itself only exists in the browser that made it. */
const checkOf = (record: string | null): string | null => (known(record) ? `https://${SITE}/trace?q=${record}` : null);
const about = (record: string | null): Pick<Card, "about" | "check"> => ({ about: known(record), check: checkOf(record) });
const cve = (record: string): string[] => (record.startsWith("CVE-") ? [`https://www.cve.org/CVERecord?id=${record}`] : []);
const day = (at: string | null | undefined): string => (at ? (formatMoment(at.slice(0, 10)) ?? "") : "");
const row = (label: string, ...lines: (string | null | undefined)[]): Card["rows"] => {
  const said = lines.filter((line): line is string => Boolean(line));
  return said.length > 0 ? [{ label, lines: said }] : [];
};

const effectCard = (e: Effect | null): Card["rows"] => effectRows(e).flatMap(([label, text]) => row(label, text));

export const newsCard = (n: News, at: string): Card => ({
  tag: LEVELS.find(([level]) => level === n.level)?.[1] ?? "News", day: newsDay(n), title: n.title, records: n.trail ?? null, rating: n.rating,
  rows: newsRows(n).filter(([label]) => DECIDE.includes(label)).flatMap(([label, text]) => row(label, text)),
  links: [...cve(n.record), ...[...n.steps, ...n.confirmed, ...n.behind].map((s) => s.url)], limit: null, ...about(n.record), at, own: false,
});

export const storyCard = (s: Story, at: string): Card => ({
  tag: "What happened", day: day(s.steps.at(-1)?.at), title: s.title, records: null,
  rows: [...row("In short", s.means), ...s.steps.flatMap((x) => row(stepTime(x.at), x.text)), ...row("In other sources", ...s.places.map((p) => `${p.publisher}: ${p.text}`)), ...row("Still open", ...s.open.map((o) => o.question))],
  links: [...cve(s.record), ...s.steps.map((x) => x.url), ...s.places.map((p) => p.url)], limit: STORY_LIMIT, ...about(s.record), at, own: false,
});

const seen = (chain: Chain) => chain.stations.filter((s) => s.state !== "not_seen");
function overChain(chain: Chain | undefined): Card["rows"] {
  if (!chain) return [];
  const gaps = chain.stations.length - seen(chain).length;
  return row("Over the chain", ...seen(chain).map((s) => `${s.publisher}: ${s.value} (${stationState(s).text})`), gaps > 0 ? `${gaps} ${gaps === 1 ? "station was" : "stations were"} not seen.` : null);
}

export function goldCard(finding: Pick<Finding, "chains"> & Partial<Pick<Finding, "effects" | "fixes">>, n: Gold, at: string): Card {
  const chain = chainOf(finding, n);
  const { title, records } = shortGold(n, chain);
  return {
    tag: "Golden nugget", day: "", title, records: records.length > 1 ? records : null,
    rows: [...row("What was found", n.title), ...effectCard(effectOf(finding, n.record)), ...row("What kind", `${goldKind(n)}.`), ...row("Why it matters", n.why), ...row("Does anyone know?", n.known), ...row("Another explanation", n.otherwise), ...row("Next step", n.next), ...overChain(chain)],
    links: [...cve(n.record), ...(chain ? seen(chain).map((s) => s.url) : [])], limit: "Loss or harm is not established.", ...about(n.record), at, own: false,
  };
}

export const chainCard = (c: Chain, at: string): Card => ({
  tag: isSilent(c) ? "Silently missing" : "Followed over the chain", day: "", title: c.title, records: chainTrail(c)?.records ?? null,
  rows: [...row("Still open", c.follow_up?.question), ...row("Next step", c.follow_up?.next), ...overChain(c), ...row("No golden nugget", c.missing)],
  links: [...cve(c.record), ...seen(c).map((s) => s.url)], limit: "Loss or harm is not established.", ...about(c.record), at, own: false,
});

const evidenceLinks = (finding: Pick<Finding, "evidence">) => finding.evidence.map((e) => e.source_url);

export function briefCard(finding: Finding, brief: Brief, subject: string, trail: Trail | null): Card {
  const record = onlyCve(finding);
  return {
    tag: finding.scope.mode === "nuggets" ? "Nuggets" : finding.scope.mode === "inquiry" ? "Discovery" : "Signal Trace", day: day(finding.observed_at), title: brief.headline, records: trail?.records ?? null,
    rows: [...effectCard(effectOf(finding, record)), ...(brief.headline.includes(subject) ? [] : row("About", subject)), ...row("What was found", ...brief.found), ...row("What is uncertain", ...brief.uncertain), ...row("What you can do", ...brief.next)],
    links: [...(record ? cve(record) : []), ...evidenceLinks(finding)], limit: ALWAYS, ...about(record), at: finding.observed_at, own: false,
  };
}

export const discoveryCard = (finding: Finding, headline: string, rows: OutcomeRow[]): Card => ({
  tag: "Discovery", day: day(finding.observed_at), title: headline, records: null, rows: rows.flatMap((r) => row(r.label, r.text)),
  links: evidenceLinks(finding), limit: ALWAYS, about: null, check: null, at: finding.observed_at, own: false,
});

/** A question, without the visitor's own notes and decisions. A raw text find has no card: it can hold a key or somebody's address. */
export function questionCard(q: Question, evidence: Finding["evidence"], at: string): Card {
  const plain = plainQuestion(q.open_question, q.subject);
  return {
    tag: "Open question", day: day(at), title: plain, records: null,
    rows: [...row("About", q.subject), ...row("Answer", q.answer), ...row("Why this question", q.hypothesis), ...(plain === q.open_question ? [] : row("Exact question", q.open_question)), ...row("Next step", q.next_step)],
    links: evidence.filter((e) => q.evidence_refs.includes(e.ref)).map((e) => e.source_url), limit: "An open question is not a finding and does not establish information loss.", ...about(q.subject), at, own: false,
  };
}

/** A value as the page shows it: version lists in words, a long text only by name. */
function valueLines(p: Comparison["panels"][number]): string[] {
  if (!p.value_present) return ["No value"];
  if (isDigest(p.value)) return ["A long text. The app shows what changed in it."];
  const read = readable(p.value, p.channel);
  return read ? read.rows.flatMap((r) => [[r.title, r.lines.join("; ")].filter(Boolean).join(": ")]) : [formatMoment(/^\d{4}-\d{2}-\d{2}(T|$)/.test(p.value) ? p.value : null) ?? p.value];
}

export function comparisonCard(c: Comparison, at: string): Card {
  const names = c.kind === "revision" ? ["Earlier", "Later"] : null;
  return {
    tag: "Comparison", day: "", title: `${fieldLabel(c.field, c.field_label)} of ${c.record}: ${resultText(c).text.toLowerCase()}`, records: pairTrail(c)?.records ?? null,
    rows: [...c.panels.flatMap((p, i) => row(`${names?.[i] ? `${names[i]}, ` : ""}${publisherName(p.publisher)}`, ...valueLines(p), p.effective_at ? `Version of ${formatMoment(p.effective_at) ?? p.effective_at}` : null)), ...row("Keep in mind", c.timing, ...c.notes)],
    links: [...cve(c.record), ...c.panels.map((p) => p.url)], limit: COMPARES, ...about(c.record), at, own: false,
  };
}

const traceRecord = (trace: AgentTrace): string | null => trace.inputs.filter((i) => i.kind === "record").map((i) => /CVE-\d{4}-\d{4,}/.exec(i.name)?.[0] ?? null)[0] ?? null;
const traceCheck = (trace: AgentTrace): Pick<Card, "about" | "check"> => {
  const record = traceRecord(trace);
  return { about: record, check: record ? `https://${SITE}/agent-trace?cve=${record}` : null };
};
const TRACE_LIMIT = "An open question is not a finding and does not establish information loss.";
/** An invented example says so on every card: somebody who gets it cannot see where it came from. */
const traceLimit = (trace: AgentTrace, asks: boolean): string | null => [trace.example ? EXAMPLE[trace.example] : "", asks ? TRACE_LIMIT : ""].filter(Boolean).join(" ") || null;

export function traceCard(trace: AgentTrace): Card {
  const outcome = traceOutcome(trace);
  const [first] = trace.questions;
  const about = trace.inputs.length === 1 ? trace.inputs[0]?.name : `${trace.inputs.length} sources`;
  return {
    tag: "Agent Trace", day: day(trace.created_at), title: outcome.headline ?? trace.verdict?.both ?? `What came out of ${about ?? "this trace"}`, records: projectTrail(trace)?.records ?? null,
    rows: [...row("About", about), ...outcome.rows.flatMap((r) => row(r.label, r.text)), ...(trace.verdict ? [...row(trace.verdict.label, trace.verdict.access), ...row("Agent", trace.verdict.agent)] : []), ...row("Start here", first && `${first.question} ${first.next}`)],
    links: trace.steps.flatMap((s) => (s.url ? [s.url] : [])), limit: traceLimit(trace, true), ...traceCheck(trace), at: trace.created_at, own: !trace.example && trace.steps.some(fromLog),
  };
}

export const stepCard = (step: TraceStep, questions: TraceQuestion[], trace: AgentTrace): Card => ({
  tag: STAGE[step.stage], day: day(step.at), title: step.headline, records: null,
  rows: [...row("How sure", `${STATE[step.state]}. ${step.note}`), ...row("What the source gives", ...step.facts.map((f) => (f.field === "sentence" ? f.value : `${f.label}: ${f.value}`))), ...row("Still open", ...questions.map((q) => q.question)), ...row("Next step", ...questions.map((q) => q.next)), ...row("Where", `${step.source}, ${step.place}.`)],
  links: step.url ? [step.url] : [], limit: traceLimit(trace, questions.length > 0), ...traceCheck(trace), at: trace.created_at, own: !trace.example && fromLog(step),
});
