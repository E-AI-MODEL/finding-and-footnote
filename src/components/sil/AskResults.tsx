import { useMutation, useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useState, type FormEvent } from "react";

import { Panel } from "@/components/sil/PageHero";
import { ask, excerpt, passagesOf, passagesOfTrace, suggest, type Hit } from "@/lib/sil.ask";
import { getRunResult } from "@/lib/sil.engine";
import { formatMoment } from "@/lib/sil.format";
import { useTrace } from "@/lib/sil.trace.store";

const link = "font-medium text-foreground underline underline-offset-4";

function Found({ hit, words }: { hit: Hit; words: string[] }) {
  const { parts, cut } = excerpt(hit.text, words);
  return (
    <li className="border-t py-3.5">
      <p className="text-[13px] text-muted-foreground">{hit.kind}{hit.record && `, ${hit.record}`}{hit.from && `. ${hit.from}`}</p>
      <p className="mt-1 text-[15px] leading-relaxed break-words">
        {parts.map((part) => part.found ? <mark key={part.at} className="bg-brand-soft font-medium text-foreground">{part.text}</mark> : <span key={part.at}>{part.text}</span>)}
      </p>
      <p className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 text-xs leading-relaxed text-muted-foreground">
        {cut && <span>Part of a longer text</span>}
        <span>Result of {formatMoment(hit.at) ?? hit.at}{hit.also > 0 && `, and in ${hit.also} older ${hit.also === 1 ? "result" : "results"}`}</span>
        {hit.run ? <Link to="/result/$id" params={{ id: hit.run }} className={link}>Open the result</Link> : <Link to="/agent-trace" className={link}>Open the trace</Link>}
        {hit.url && <a href={hit.url} target="_blank" rel="noopener noreferrer" className={link}>Open the source</a>}
      </p>
    </li>
  );
}

async function readAll(ids: string[]) {
  const read = await Promise.all(ids.map(async (id) => ({ id, reply: await getRunResult({ data: { id } }) })));
  return read.flatMap(({ id, reply }) => (reply.ok && reply.data.finding ? [{ id, finding: reply.data.finding }] : []));
}

/** One question to everything that was found before. It gives passages, or says that there are none. */
export function AskResults({ ids }: { ids: string[] }) {
  const [typed, setTyped] = useState("");
  const { trace } = useTrace();
  const search = useMutation({
    mutationFn: async (question: string) => {
      const usable = await readAll(ids);
      const passages = [...usable.flatMap(({ id, finding }) => passagesOf(finding, id)), ...(trace ? passagesOfTrace(trace) : [])];
      return { ...ask(question, passages), question, searched: usable.length, passages: passages.length, empty: ids.length - usable.length, trace: trace !== null };
    },
  });
  // From the newest results only: enough for a few questions, without reading everything when the page opens.
  const newest = ids.slice(0, 5);
  const offered = useQuery({ queryKey: ["ask-suggestions", newest], queryFn: async () => suggest((await readAll(newest)).flatMap(({ id, finding }) => passagesOf(finding, id))), staleTime: Infinity });
  const submit = (event: FormEvent) => { event.preventDefault(); if (typed.trim()) search.mutate(typed.trim()); };
  const done = search.data;
  return (
    <Panel id="ask-title" title="Ask your results">
      <form onSubmit={submit}>
        <label htmlFor="ask-question" className="text-sm leading-relaxed text-muted-foreground">Search everything you found before. You get the passages with their source, not a new text.</label>
        <div className="mt-2 flex gap-2">
          <input id="ask-question" type="search" enterKeyHint="search" autoComplete="off" maxLength={300} value={typed} onChange={(event) => setTyped(event.target.value)} placeholder="When is CVE-2026-1234 due?" className="min-h-11 w-full min-w-0 rounded-lg border border-input bg-card px-3 text-base sm:text-sm" />
          <button type="submit" disabled={search.isPending || typed.trim() === ""} className="min-h-11 shrink-0 rounded-lg bg-brand px-4 text-sm font-medium text-brand-foreground hover:bg-brand/90 disabled:opacity-60">Ask</button>
        </div>
      </form>
      {offered.data && offered.data.length > 0 && (
        <div className="mt-3">
          <p id="ask-offered" className="text-xs text-muted-foreground">Your results can answer</p>
          <ul aria-labelledby="ask-offered" className="mt-1.5 flex flex-wrap gap-2">
            {offered.data.map((question) => (
              <li key={question}><button type="button" disabled={search.isPending} onClick={() => { setTyped(question); search.mutate(question); }} className="min-h-10 rounded-lg border bg-secondary px-3 py-1.5 text-left text-sm hover:bg-accent">{question}</button></li>
            ))}
          </ul>
        </div>
      )}
      <div aria-live="polite">
        {search.isPending && <p className="mt-3 text-sm text-muted-foreground">Reading your results</p>}
        {search.isError && <p role="alert" className="mt-3 text-sm">Your results could not be read. Reload the page and try again.</p>}
        {done && !search.isPending && (
          <div className="mt-4">
            {done.hits.length > 0 ? (
              <ol>{done.hits.map((hit) => <Found key={`${hit.kind}|${hit.from}|${hit.text}`} hit={hit} words={done.words} />)}</ol>
            ) : (
              <div className="border-t pt-3.5">
                <p className="text-[15px] font-medium">Your results do not support an answer to this.</p>
                <p className="mt-1 text-sm leading-relaxed text-muted-foreground">
                  {done.words.length === 0 ? "Use a word that says what you are looking for, such as a CVE number, a product or a date." : done.missing.length > 0 ? `Not found in any result: ${done.missing.join(", ")}.` : "The words occur, but no passage holds enough of them together."}{" "}
                  That does not mean it is not so. <Link to="/trace" className={link}>Trace a record</Link> to look at the sources.
                </p>
              </div>
            )}
            <p className="border-t pt-3 text-xs leading-relaxed text-muted-foreground">
              Searched {done.passages} passages in {done.searched} {done.searched === 1 ? "result" : "results"}{done.trace && " and the open Agent Trace"}{done.empty > 0 && `. ${done.empty} without a result ${done.empty === 1 ? "was" : "were"} left out`}. Found by words, without an AI model; a passage can use other words for the same thing. Nothing was sent.
              {done.hits.length > 0 && done.missing.length > 0 && ` Not found in any result: ${done.missing.join(", ")}.`}
            </p>
          </div>
        )}
      </div>
    </Panel>
  );
}
