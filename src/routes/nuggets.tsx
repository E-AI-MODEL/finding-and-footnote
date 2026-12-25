import { createFileRoute, Link } from "@tanstack/react-router";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { toast } from "sonner";

import { HoldButton } from "@/components/sil/controls";
import { exportChoices } from "@/components/sil/ExportMenu";
import { NewsView } from "@/components/sil/NewsView";
import { PageHero, Panel } from "@/components/sil/PageHero";
import { WhatNow } from "@/components/sil/WhatNow";
import { Working } from "@/components/sil/Working";
import { cancelRun, getRunResult, listRuns, startRun } from "@/lib/sil.engine";
import { formatMoment } from "@/lib/sil.format";
import { endedText, isActive, PROBLEM, sourceWarnings } from "@/lib/sil.labels";
import type { Finding, RunStatus } from "@/lib/sil.schema";

const ABOUT = "Security news you may have missed: attacks that a record mentions, fixes that were not enough, and what large makers have just published.";

export const Route = createFileRoute("/nuggets")({
  head: () => ({ meta: [{ title: "Nuggets | SIL Explorer" }, { name: "description", content: ABOUT }] }),
  component: Nuggets,
});

const cveIn = (text: string) => /CVE-\d{4}-\d{4,}/i.exec(text)?.[0].toUpperCase() ?? null;
const oneOf = (run: RunStatus) => run.scope.identifiers[0] ?? null;

function useResult(run: RunStatus | undefined) {
  const ready = Boolean(run && (run.final_available || run.partial_available));
  const result = useQuery({
    queryKey: ["run", run?.id, "news", run?.updated_at], enabled: ready,
    queryFn: () => getRunResult({ data: { id: run?.id ?? "" } }), placeholderData: (before) => before,
  });
  const finding = ready && result.data?.ok ? result.data.data.finding : null;
  return finding?.run_id === run?.id ? finding : null;
}

/** What one check gave: the news, or one plain line when there is none. Sources that did not answer are always named. */
function Outcome({ finding, cve }: { finding: Finding; cve: string | null }) {
  const warnings = sourceWarnings(finding);
  const none = !finding.fixes?.length;
  return (
    <>
      <NewsView finding={finding} />
      {none && <p className="mb-4 text-[15px] leading-relaxed">{cve
        ? `NVD gives no later record that speaks about the fix of ${cve}, and the record itself names no withdrawn fix or attack. That does not prove that the fix is enough.`
        : "Nothing this time that stands on a record of the last 3 days."}</p>}
      {warnings.length > 0 && <p className="mb-4 text-sm leading-relaxed text-muted-foreground">Not everything could be read: {[...new Set(warnings.map((w) => w.source))].join(", ")}. News can be missing. Try again in a minute.</p>}
    </>
  );
}

function Nuggets() {
  const client = useQueryClient();
  const [starting, setStarting] = useState(false);
  const [stopping, setStopping] = useState(false);
  const [typed, setTyped] = useState("");
  const runs = useQuery({ queryKey: ["runs"], queryFn: listRuns, refetchInterval: (query) => (query.state.data?.ok && query.state.data.data.runs.some(isActive) ? 1000 : 5000) });
  const all = runs.data?.ok ? runs.data.data.runs : [];
  const busy = all.find(isActive);
  const running = busy?.scope.mode === "nuggets" ? busy : undefined;
  const mine = all.filter((r) => r.scope.mode === "nuggets");
  const lastNews = mine.find((r) => !oneOf(r) && !isActive(r) && (r.final_available || r.partial_available));
  const newest = mine.find((r) => !isActive(r));
  const lastOne = newest && oneOf(newest) && newest.final_available ? newest : undefined;
  const interim = useResult(running);
  const news = useResult(lastNews);
  const one = useResult(lastOne);

  async function start(cve: string | null) {
    setStarting(true);
    try {
      const reply = await startRun({ data: { question: "", nuggets: { cve } } });
      if (!reply.ok) toast.error(PROBLEM[reply.problem]);
      await client.invalidateQueries({ queryKey: ["runs"] });
    } catch {
      toast.error(PROBLEM.backend_unavailable);
    } finally {
      setStarting(false);
    }
  }
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const cve = cveIn(typed);
    if (cve) void start(cve);
    else toast.error("Type a CVE number, such as CVE-2026-34197.");
  }
  async function stop(id: string) {
    setStopping(true);
    try { await cancelRun({ data: { id } }); await client.invalidateQueries({ queryKey: ["runs"] }); } catch { toast.error("Stopping failed"); } finally { setStopping(false); }
  }

  if (starting || running) {
    const cve = running ? oneOf(running) : null;
    return (
      <div>
        <Working title={interim ? "First news is in, still looking" : cve ? `Checking ${cve}` : "Looking for news"} now={running?.live?.now ?? "Loading the research engine. The first time takes a little longer."}>
          {running && <div className="mt-3"><HoldButton label="Hold to stop" busyLabel="Stopping…" busy={stopping || running.cancel_requested} onConfirm={() => void stop(running.id)} /></div>}
        </Working>
        {interim && <div className="mt-6"><NewsView finding={interim} /></div>}
      </div>
    );
  }
  const blocked = Boolean(busy);
  const failed = newest && !newest.final_available ? endedText(newest) : null;
  return (
    <div>
      <PageHero title="Nuggets"><p>{ABOUT}</p></PageHero>
      <div className="page-panels">
        <div>
          <button type="button" disabled={blocked} onClick={() => void start(null)} className="press inline-flex min-h-14 w-full cursor-pointer items-center justify-center rounded-xl bg-brand px-5 text-base font-semibold text-brand-foreground hover:bg-brand/90 disabled:opacity-65">Get the news</button>
          <p className="mt-2 text-sm text-muted-foreground">Reads the last 3 days. The first news shows while it is still looking.</p>
          {blocked && <p role="status" className="mt-2 text-sm">Another check is running. Wait until it is done, or stop it first.</p>}
          {failed && <p role="alert" className="mt-2 text-sm leading-relaxed">{failed.title}. {failed.text}</p>}
        </div>
        <Panel id="one-title" title="Already patched something?">
          <form onSubmit={submit} className="flex flex-wrap gap-2">
            <label htmlFor="nuggets-cve" className="w-full text-sm text-muted-foreground">Check whether that fix was enough.</label>
            <input id="nuggets-cve" value={typed} onChange={(event) => setTyped(event.target.value)} maxLength={60} autoComplete="off" autoCapitalize="characters" autoCorrect="off" spellCheck={false} enterKeyHint="search"
              placeholder="CVE-2026-34197" className="min-h-12 min-w-0 flex-1 rounded-lg border border-input bg-card px-3 font-mono text-base" />
            <button type="submit" disabled={blocked || typed.trim().length < 9} className="press min-h-12 cursor-pointer rounded-lg bg-primary px-5 text-sm font-semibold text-primary-foreground disabled:opacity-60">Check</button>
          </form>
        </Panel>
        {one && lastOne && (
          <section aria-labelledby="one-result">
            <h2 id="one-result" className="mb-2 text-base font-semibold">{oneOf(lastOne)}</h2>
            <Outcome finding={one} cve={oneOf(lastOne)} />
            <p className="text-sm"><Link to="/trace" search={{ q: oneOf(lastOne) ?? "" }} className="inline-flex min-h-11 items-center font-medium text-brand underline underline-offset-4">Compare it across all sources</Link></p>
          </section>
        )}
        {news && lastNews && (
          <section aria-labelledby="news-result">
            <h2 id="news-result" className="mb-2 flex flex-wrap items-baseline justify-between gap-2 text-base font-semibold">Latest news <span className="text-xs font-normal text-muted-foreground">{formatMoment(news.observed_at)}</span></h2>
            <Outcome finding={news} cve={null} />
            <WhatNow choices={exportChoices(news, news.run_id)} note="This result stays on this device for three days." />
          </section>
        )}
      </div>
    </div>
  );
}
