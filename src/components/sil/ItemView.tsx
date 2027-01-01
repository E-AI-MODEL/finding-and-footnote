import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate } from "@tanstack/react-router";
import { ArrowRight } from "lucide-react";

import { cancelRun, getRunChain, waitingQuestions } from "@/lib/sil.engine";
import { evidenceNumbers } from "@/lib/sil.report";
import { isActive } from "@/lib/sil.labels";
import { useRuns } from "@/lib/sil.latest";
import { inquiryStatus } from "@/lib/sil.inquiry";
import { isAgentPage, questionsAbout, type Item } from "@/lib/sil.items";
import type { Finding, Origin } from "@/lib/sil.schema";
import { cveId } from "@/lib/sil.trace";
import { ActionBar, step, type Layer } from "./ActionBar";
import { ComparisonView } from "./ComparisonView";
import { DeepSearch, deepInput, DEEP_NOTE } from "./DeepSearch";
import { Disclosure } from "./Disclosure";
import { Followed, GoldCard, useGoldHistory } from "./GoldView";
import { ItemRow } from "./ItemRow";
import { useStartSearch } from "./Leads";
import { NewsView } from "./NewsView";
import { NuggetBody } from "./NuggetBody";
import { QuestionView, useBoard } from "./QuestionView";
import { RunProgress } from "./RunProgress";
import { StepResult, stepQuery } from "./StepResult";
import { Told } from "./StoryView";
import { STORY_LIMIT } from "@/lib/sil.story";

const away = (url: string, name: string) => <a key={name + url} href={url} target="_blank" rel="noopener noreferrer" className="inline-flex min-h-11 items-center font-medium underline underline-offset-4">{name}<span className="sr-only"> (opens in a new window)</span></a>;

/** The item itself, in the same card that it has everywhere. */
function Body({ item, finding }: { item: Item; finding: Finding }) {
  const { body } = item;
  const history = useGoldHistory(finding);
  if (body.type === "news") return <NewsView finding={finding} only={body.news.id} />;
  if (body.type === "gold") return <ul><GoldCard finding={finding} n={body.gold} before={history?.[body.gold.id]} place={finding.scope.mode === "nuggets" && finding.scope.identifiers.length === 0 ? "page" : null} /></ul>;
  const inner = body.type === "story" ? <><Told s={body.story} lead at={finding.final ? finding.observed_at : null} /><p className="mt-3 text-xs text-muted-foreground">{STORY_LIMIT}</p></>
    : body.type === "chain" ? <ul><Followed finding={finding} c={body.chain} before={history?.[body.chain.id]} at={finding.observed_at} /></ul>
    : body.type === "question" ? <QuestionView q={body.question} finding={finding} found={finding.nuggets?.find((n) => n.question === body.question.open_question)} />
    : body.type === "compare" ? <Compared rows={body.rows} finding={finding} title={item.title} item={item.key} />
    : body.type === "text" ? <><h2 className="text-lg leading-snug font-semibold">{item.title}</h2><p className="mt-1 mb-3 text-sm text-muted-foreground">To check, not confirmed yet.</p><NuggetBody nugget={body.nugget} /><p className="mt-3 text-[15px] leading-relaxed"><span className="font-semibold">Next step: </span>{body.nugget.next}</p></>
    : <>
        <h2 className="text-lg leading-snug font-semibold break-words">{item.title}</h2>
        <p className="mt-2 text-[15px] leading-relaxed break-words">{item.why}{body.type === "rating" && " Each source uses its own scale."}</p>
        {body.type === "rating" && body.rating.reason && <p className="mt-2 text-sm leading-relaxed break-words text-muted-foreground">{body.rating.reason.publisher}: “{body.rating.reason.text}”</p>}
        <p className="mt-2 flex flex-wrap gap-x-5 text-sm">{body.type === "rating" ? body.rating.said.map((s) => away(s.url, s.publisher)) : body.point.links.map((l) => away(l.url, l.name))}</p>
      </>;
  return <article className="panel panel-working">{inner}</article>;
}

function Compared({ rows, finding, title, item }: { item: string; rows: Extract<Item["body"], { type: "compare" }>["rows"]; finding: Finding; title: string }) {
  const navigate = useNavigate();
  const numbers = evidenceNumbers(finding);
  const evidence = new Map(finding.evidence.map((e) => [e.ref, e]));
  const [first, ...rest] = rows;
  const view = (c: (typeof rows)[number], at: string | null) => <ComparisonView key={c.id} at={at} comparison={c} numbers={numbers} evidence={evidence} proof={false} onEvidence={(ref) => void navigate({ to: ".", search: { item, view: "evidence", ref } })} />;
  return (
    <>
      <h2 className="mb-3 text-lg leading-snug font-semibold break-words">{title}</h2>
      {first && view(first, finding.final ? finding.observed_at : null)}
      {rest.length > 0 && <Disclosure label={`${rest.length} more in the same record`} className="mt-3 text-sm"><div className="grid gap-2">{rest.map((c) => view(c, null))}</div></Disclosure>}
    </>
  );
}

const PART: Partial<Record<Item["body"]["type"], string>> = { gold: "gold", chain: "gold", text: "unusual", compare: "differences", story: "differences", rating: "key-facts" };

/** One item: what it is, what a follow-up brought, and the one next step. The reader stays here while a follow-up runs. */
export function ItemView({ item, items, list, finding, id, layer, words }: { item: Item; items: Item[]; list: Item[]; finding: Finding; id: string; layer: Layer; words: (item: Item) => string | null }) {
  const search = useStartSearch();
  const runs = useRuns();
  const board = useBoard().data;
  const waiting = useQuery({ queryKey: ["waiting-questions", id], queryFn: waitingQuestions });
  const q = item.body.type === "question" ? item.body.question : null;
  const steps = runs.filter((r) => r.origin?.item === item.key && (q !== null || r.origin.run === id));
  const active = steps.find(isActive);
  const done = steps.filter((r) => !isActive(r));
  const last = done.find((r) => r.final_available);
  const lastResult = useQuery(stepQuery(last));
  const after = last && lastResult.data?.ok ? lastResult.data.data.finding : null;
  const from = after && last ? { finding: after, id: last.id } : { finding, id };
  const chain = useQuery({ queryKey: ["run", from.id, "chain", steps.length], queryFn: () => getRunChain({ data: { id: from.id } }) });
  const entry = q ? board?.entries.find((e) => e.item.id === q.id) : undefined;
  const origin: Origin = { run: id, item: item.key, title: item.title.slice(0, 600) };
  const record = q ? q.subject : item.records.find((r) => cveId(r)) ?? item.records[0] ?? null;
  const cve = record ? cveId(record) : null;
  // The result is already the check of this one record: looking into it again would bring the same.
  const same = finding.scope.mode !== "nuggets" && finding.scope.identifiers.length === 1 && finding.scope.identifiers[0] === record;
  const about = questionsAbout(items, item);
  const gap = waiting.data?.questions.find((w) => w.question === (q?.open_question ?? ""))?.gap;
  const blocked = runs.some(isActive) || search.busy !== null;
  const toPage = q && isAgentPage(q) && q.subject ? q.subject : null;
  const look = record && !same && !last && !toPage ? record : null;
  const deep = !look && !toPage ? deepInput(from.finding, chain.data?.explored) : null;
  const at = list.findIndex((i) => i.key === item.key);
  const [before, next] = [list[at - 1], list[at + 1]];
  const go = (i: Item): Layer => ({ item: i.key, view: layer.view });
  const ended = !active && !look && !toPage && !deep && chain.data !== undefined;
  const open = q ? item.title : about[0]?.title;
  return (
    <div className="page-panels pt-4">
      <h1 className={steps.length > 0 ? "text-[15px] leading-snug font-medium break-words" : "sr-only"}>{steps.length > 0 && <span className="sil-section-tag mb-1 block">You are looking into</span>}{item.title}</h1>
      {search.problem && <p role="alert" className="rounded-lg border border-brand/40 bg-card p-4 text-[15px] leading-relaxed">{search.problem}</p>}
      {active && <RunProgress run={active} stopping={active.cancel_requested} onStop={() => void cancelRun({ data: { id: active.id } })} />}
      {done.slice(0, 1).map((run) => <StepResult key={run.id} run={run} start={finding} earlier={done.slice(1)} entry={entry} number={done.length} />)}
      {done.length > 1 && <Disclosure label={done.length === 2 ? "Step 1" : `Earlier steps (${done.length - 1})`} className="panel"><div className="space-y-5">{done.slice(1).map((run, i) => <StepResult key={run.id} run={run} start={finding} earlier={done.slice(i + 2)} entry={undefined} number={done.length - i - 1} />)}</div></Disclosure>}
      <Body item={item} finding={finding} />
      {about.length > 0 && <section aria-label="Open questions about this" className="panel panel-working"><p className="text-[15px] font-semibold">Still open about this</p><ul className="sil-item-list mt-1">{about.slice(0, 3).map((i) => <ItemRow key={i.key} tag={i.kind} title={i.title} aside={words(i)} to={{ item: i.key, view: layer.view }} />)}</ul></section>}
      <div className="panel">
        {cve && (
          <Disclosure label="Other ways to look further" className="border-t-0! text-sm">
            <ul className="sil-item-list">
              <li><Link to="/agent-trace" search={{ cve, run: id, from: item.key }} className="sil-item-row"><span>Projects that name {cve}<span className="block text-muted-foreground">See who works on it, and where agents take part.</span></span><ArrowRight className="size-4 text-(--dossier-red)" aria-hidden="true" /></Link></li>
              {finding.scope.mode !== "nuggets" && <li><button type="button" disabled={blocked} onClick={() => search.repeat({ question: "", nuggets: { cve }, origin })} className="sil-item-row w-full cursor-pointer text-left disabled:opacity-60"><span>Was the fix enough?<span className="block text-muted-foreground">Checks later records and who is still behind.</span></span><ArrowRight className="size-4 text-(--dossier-red)" aria-hidden="true" /></button></li>}
              {!same && last && <li><button type="button" disabled={blocked} onClick={() => search.trace(cve, undefined, origin)} className="sil-item-row w-full cursor-pointer text-left disabled:opacity-60"><span>Compare {cve} again<span className="block text-muted-foreground">Asks every source once more.</span></span><ArrowRight className="size-4 text-(--dossier-red)" aria-hidden="true" /></button></li>}
            </ul>
          </Disclosure>
        )}
        <p className={`text-sm ${cve ? "border-t" : ""}`}><Link to="." search={{ item: item.key, view: "evidence" }} hash={PART[item.body.type] ?? "evidence"} className="flex min-h-11 items-center justify-between font-medium">How we know this<ArrowRight className="size-4 text-(--dossier-red)" aria-hidden="true" /></Link></p>
      </div>
      {deep && <p className="text-sm leading-relaxed text-muted-foreground">{DEEP_NOTE}</p>}
      {ended && <p className="text-sm leading-relaxed text-muted-foreground"><span className="font-semibold text-foreground">This is as far as the public sources go. </span>{open && (!entry || ["open", "unconfirmed"].includes(inquiryStatus(entry))) ? `Still open: ${open} ` : ""}{STORY_LIMIT}</p>}
      {(before || next) && <p className="flex items-center justify-between gap-4 text-sm">{before ? <Link to="." search={{ item: go(before).item, view: layer.view }} className="inline-flex min-h-11 items-center font-medium underline underline-offset-4">Previous</Link> : <span />}<span className="text-muted-foreground">{at + 1} of {list.length}</span>{next ? <Link to="." search={{ item: go(next).item, view: layer.view }} className="inline-flex min-h-11 items-center font-medium underline underline-offset-4">Next</Link> : <span />}</p>}
      <ActionBar back={{ view: layer.view }} label={layer.view === "all" ? "All" : layer.view === "questions" ? "Questions" : "Overview"}>
        {active ? null
          : look ? <button type="button" disabled={blocked} onClick={() => search.trace(look, gap, origin)} className={step}>{search.busy !== null ? "Starting…" : blocked ? "Another check is running" : "Look into this"} <ArrowRight className="size-4" aria-hidden="true" /></button>
          : toPage ? <Link to="/agent-trace" search={{ source: toPage, run: id, from: item.key }} className={step}>Follow in Agent Trace <ArrowRight className="size-4" aria-hidden="true" /></Link>
          : deep ? <DeepSearch input={deep} id={from.id} search={search} origin={origin} disabled={blocked} />
          : next ? <Link to="." search={{ item: next.key, view: layer.view }} className={step}>Next: {next.kind.toLowerCase()} <ArrowRight className="size-4" aria-hidden="true" /></Link> : null}
      </ActionBar>
    </div>
  );
}
