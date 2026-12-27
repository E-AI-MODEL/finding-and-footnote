import { createFileRoute, Link } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { ArrowRight } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { toast } from "sonner";

import { ExportPage } from "@/components/sil/AuditDetails";
import { HoldButton } from "@/components/sil/controls";
import { ExportMenu, exportChoices } from "@/components/sil/ExportMenu";
import { Disclosure } from "@/components/sil/Disclosure";
import { GoldCard, OtherFacts, useGoldHistory } from "@/components/sil/GoldView";
import { NewsView } from "@/components/sil/NewsView";
import { PageHero, Panel } from "@/components/sil/PageHero";
import { ReadAt } from "@/components/sil/ReadAt";
import { Remember } from "@/components/sil/Remember";
import { StoryView } from "@/components/sil/StoryView";
import { WhatNow } from "@/components/sil/WhatNow";
import { Working } from "@/components/sil/Working";
import { allRead, takeIn, useFeed } from "@/lib/sil.feed";
import type { Gold } from "@/lib/sil.gold";
import { cancelRun, newsHistory, startRun } from "@/lib/sil.engine";
import { lastNews, useResult, useRuns } from "@/lib/sil.latest";
import { endedText, isActive, PROBLEM, sourceWarnings } from "@/lib/sil.labels";
import { useReady } from "@/lib/sil.ready";
import { remember, remembered, useRemembered } from "@/lib/sil.remember";
import { deliverFile } from "@/lib/sil.actions";
import { newsExport, verifyAuditDigest } from "@/lib/sil.report";
import type { Finding, RunStatus } from "@/lib/sil.schema";
import { untold } from "@/lib/sil.story";

const ABOUT = "What changed in the last days, and who has not caught up yet: attacks, fixes that were not enough, and corrections that did not reach everyone. With a digest to pass on.";

export const Route = createFileRoute("/nuggets")({
  head: () => ({ meta: [{ title: "Nuggets | SIL Explorer" }, { name: "description", content: ABOUT }] }),
  component: Nuggets,
});

const cveIn = (text: string) => /CVE-\d{4}-\d{4,}/i.exec(text)?.[0].toUpperCase() ?? null;
const oneOf = (run: RunStatus) => run.scope.identifiers[0] ?? null;

/** What one check gave: first what stands out over the chain, then the news, then what else was followed. Sources that did not answer are always named. */
function Outcome({ finding, cve }: { finding: Finding; cve: string | null }) {
  const warnings = sourceWarnings(finding);
  const none = !finding.fixes?.length;
  const found = (finding.gold ?? []).length > 0;
  const other = untold(finding);
  const corrected = (finding.chains ?? []).some((c) => c.subject === "versions");
  const before = useGoldHistory(finding);
  const feed = useFeed();
  // A golden nugget that stood here before is still true. It makes room for what is new. Somebody who asks for one CVE sees all of it.
  const all = finding.gold ?? [];
  const away = cve ? [] : all.filter((n) => feed.some((item) => item.key === n.id && item.away));
  const seen = cve ? [] : all.filter((n) => before?.[n.id] && !away.includes(n));
  const fresh = all.filter((n) => !seen.includes(n) && !away.includes(n));
  const gold = (rows: Gold[], place: "page" | "away" | null = cve || !finding.final ? null : "page") => <ul className="space-y-5">{rows.map((n) => <GoldCard key={n.id} finding={finding} n={n} before={before?.[n.id]} place={place} />)}</ul>;
  return (
    <>
      {fresh.length > 0 && (
        <section aria-label="Golden nuggets" className="mb-5">
          <p className="mb-3 text-[15px]"><span className="font-semibold">Golden nuggets.</span> Found by following a correction to everybody who should have it. No source shows this by itself.</p>
          {gold(fresh)}
        </section>
      )}
      <NewsView finding={finding} />
      {seen.length > 0 && <Disclosure label={`Golden nuggets seen before (${seen.length})`} className="panel mb-5 text-sm"><div className="py-3">{gold(seen)}</div></Disclosure>}
      {away.length > 0 && <Disclosure label={`Golden nuggets put away (${away.length})`} className="panel mb-5 text-sm"><div className="py-3">{gold(away, "away")}</div></Disclosure>}
      {none && !found && <p className="mb-4 text-[15px] leading-relaxed">{cve
        ? `NVD gives no later record that speaks about the fix of ${cve}, and the record itself names no withdrawn fix or attack. That does not prove that the fix is enough.${corrected ? " Its list of affected versions did change. See below what changed." : ""}`
        : "Nothing this time that stands on a record of the last days."}</p>}
      {warnings.length > 0 && <p className="mb-4 text-sm leading-relaxed text-muted-foreground">Not everything could be read: {[...new Set(warnings.map((w) => w.source))].join(", ")}. News can be missing. Try again in a minute.</p>}
      <OtherFacts finding={finding} before={before} label="Who took it over, and who did not" className="panel mb-5 text-sm" />
      {other.length > 0 && <Disclosure label={`Other changes in the records that were read (${other.length})`} className="panel mb-5"><div className="pt-3"><StoryView at={finding.final ? finding.observed_at : null} finding={{ fixes: finding.fixes, stories: other }} /></div></Disclosure>}
    </>
  );
}

async function exportAll() {
  try {
    const findings = await newsHistory();
    if (findings.length === 0 || !(await Promise.all(findings.map(verifyAuditDigest))).every(Boolean)) throw new Error("Nothing verified to export");
    await deliverFile(new Blob([JSON.stringify(await newsExport(findings), null, 2)], { type: "application/json;charset=utf-8" }), "sil-explorer-nuggets-all-checks.json");
  } catch { toast.error("Export refused: a result could not be verified, or there is none"); }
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
    void takeIn(news, false);
    void allRead();
    if (remembered().unread !== null) remember({ unread: null });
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
        <Working title={interim ? "First news is in. Now following who took it over" : cve ? `Checking ${cve}` : "Looking for news"} now={running?.live?.now ?? "Loading the research engine. The first time takes a little longer."}>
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
          <button type="button" disabled={blocked || !ready} onClick={() => void start(null)} className="press inline-flex min-h-14 w-full cursor-pointer items-center justify-center rounded-lg action px-5 text-base font-semibold disabled:opacity-65">Get the news <ArrowRight className="ml-2 size-5" strokeWidth={1.75} aria-hidden="true" /></button>
          <p className="mt-2 text-sm text-muted-foreground">The first news shows while it is still looking. After that it follows corrections of the past week to who still has the old version.</p>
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
            <div className="mb-3 flex items-center justify-between gap-3"><h2 id="news-result" className="text-base font-semibold">Latest news</h2><ExportMenu finding={news} id={news.run_id} onAgain={null} /></div>
            <ReadAt at={news.observed_at} className="-mt-2 mb-3" />
            <Outcome finding={news} cve={null} />
            <WhatNow choices={exportChoices(news, news.run_id)} note="This result stays on this device for three days." />
            <ExportPage name="nuggets" label="Export all checks (raw JSON)" hint="Every finished check of Nuggets that is still on this device, with its evidence. For this result only, choose “Keep the evidence” above." onExport={() => void exportAll()} />
          </section>
        )}
      </div>
    </div>
  );
}
