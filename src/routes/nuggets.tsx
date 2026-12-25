import { createFileRoute, Link } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { ArrowRight } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { toast } from "sonner";

import { HoldButton } from "@/components/sil/controls";
import { ExportMenu, exportChoices } from "@/components/sil/ExportMenu";
import { NewsView } from "@/components/sil/NewsView";
import { PageHero, Panel } from "@/components/sil/PageHero";
import { Remember } from "@/components/sil/Remember";
import { WhatNow } from "@/components/sil/WhatNow";
import { Working } from "@/components/sil/Working";
import { cancelRun, startRun } from "@/lib/sil.engine";
import { formatMoment } from "@/lib/sil.format";
import { lastNews, useResult, useRuns } from "@/lib/sil.latest";
import { endedText, isActive, PROBLEM, sourceWarnings } from "@/lib/sil.labels";
import { useReady } from "@/lib/sil.ready";
import { addSeen, remember, remembered, useRemembered } from "@/lib/sil.remember";
import type { Finding, RunStatus } from "@/lib/sil.schema";

const ABOUT = "Security news you may have missed: attacks that a record mentions, fixes that were not enough, and critical flaws in products that were attacked before.";

export const Route = createFileRoute("/nuggets")({
  head: () => ({ meta: [{ title: "Nuggets | SIL Explorer" }, { name: "description", content: ABOUT }] }),
  component: Nuggets,
});

const cveIn = (text: string) => /CVE-\d{4}-\d{4,}/i.exec(text)?.[0].toUpperCase() ?? null;
const oneOf = (run: RunStatus) => run.scope.identifiers[0] ?? null;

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
  const ready = useReady();
  const [starting, setStarting] = useState(false);
  const [stopping, setStopping] = useState(false);
  const [typed, setTyped] = useState("");
  const all = useRuns();
  const busy = all.find(isActive);
  // A search that the app started by itself does not take the page away from somebody who is reading.
  const { auto } = useRemembered();
  const byItself = busy !== undefined && busy.id === auto;
  const running = busy?.scope.mode === "nuggets" && !byItself ? busy : undefined;
  const mine = all.filter((r) => r.scope.mode === "nuggets");
  const newsRun = lastNews(all);
  const newest = mine.find((r) => !isActive(r));
  const lastOne = newest && oneOf(newest) && newest.final_available ? newest : undefined;
  const interim = useResult(running);
  const news = useResult(newsRun);
  const one = useResult(lastOne);

  // What stands on this page has been seen: only what comes after it is new. The news of a search by itself is counted first (AutoNews).
  useEffect(() => {
    if (!news || news.run_id === auto) return;
    const kept = remembered();
    const ids = (news.fixes ?? []).map((n) => n.id);
    if (kept.unread !== null || ids.some((id) => !kept.seen.includes(id))) remember({ unread: null, seen: addSeen(kept.seen, ids) });
  }, [news, auto]);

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
        <Panel id="get-title" title="News of the last 3 days">
          <button type="button" disabled={blocked || !ready} onClick={() => void start(null)} className="press inline-flex min-h-14 w-full cursor-pointer items-center justify-center rounded-xl bg-brand px-5 text-base font-semibold text-brand-foreground hover:bg-brand/90 disabled:opacity-65">Get the news <ArrowRight className="ml-2 size-5" strokeWidth={1.75} aria-hidden="true" /></button>
          <p className="mt-2 text-sm text-muted-foreground">The first news shows while it is still looking.</p>
          {blocked && <p role="status" className="mt-2 text-sm">{byItself ? "Looking for new news now, because you asked for that under Remember. You can keep reading." : "Another check is running. Wait until it is done, or stop it first."}</p>}
          {failed && <p role="alert" className="mt-2 text-sm leading-relaxed">{failed.title}. {failed.text}</p>}
        </Panel>
        <Remember />
        <Panel id="one-title" title="Already patched something?">
          <form onSubmit={submit}>
            <label htmlFor="nuggets-cve" className="text-sm text-muted-foreground">Check whether that fix was enough.</label>
            <div className="sil-front-input mt-1.5 bg-card">
              <input id="nuggets-cve" value={typed} onChange={(event) => setTyped(event.target.value)} maxLength={60} autoComplete="off" autoCapitalize="characters" autoCorrect="off" spellCheck={false} enterKeyHint="search" placeholder="CVE-2026-34197" />
              <button type="submit" disabled={blocked || typed.trim().length < 9}>Check <ArrowRight size={15} aria-hidden="true" /></button>
            </div>
          </form>
        </Panel>
        {one && lastOne && (
          <section aria-labelledby="one-result">
            <div className="mb-3 flex items-center justify-between gap-3"><h2 id="one-result" className="text-base font-semibold">{oneOf(lastOne)}</h2><ExportMenu finding={one} id={one.run_id} onAgain={null} /></div>
            <Outcome finding={one} cve={oneOf(lastOne)} />
            <p className="text-sm"><Link to="/trace" search={{ q: oneOf(lastOne) ?? "" }} className="inline-flex min-h-11 items-center font-medium text-brand underline underline-offset-4">Compare it across all sources</Link></p>
          </section>
        )}
        {news && newsRun && (
          <section aria-labelledby="news-result">
            <div className="mb-3 flex items-center justify-between gap-3"><h2 id="news-result" className="text-base font-semibold">Latest news <span className="block text-xs font-normal text-muted-foreground">{formatMoment(news.observed_at)}</span></h2><ExportMenu finding={news} id={news.run_id} onAgain={null} /></div>
            <Outcome finding={news} cve={null} />
            <WhatNow choices={exportChoices(news, news.run_id)} note="This result stays on this device for three days." />
          </section>
        )}
      </div>
    </div>
  );
}
