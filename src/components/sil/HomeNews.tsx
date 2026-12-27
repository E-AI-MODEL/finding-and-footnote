import { useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "@tanstack/react-router";
import { ArrowRight } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { startRun } from "@/lib/sil.engine";
import { useFeed } from "@/lib/sil.feed";
import { isActive, PROBLEM } from "@/lib/sil.labels";
import { lastNews, useResult, useRuns } from "@/lib/sil.latest";
import { LEVELS } from "@/lib/sil.news";
import { matchesIn, placeOf } from "@/lib/sil.mine";
import { useRemembered } from "@/lib/sil.remember";
import { NewsTop } from "./NewsView";
import { ReadAt } from "./ReadAt";
import { Drawing } from "./RecordTrail";
import { SeverityScale } from "./SeverityScale";
import { useReady } from "@/lib/sil.ready";

// The real records of June 2026, for a first visit: what this app finds, not an invented example.
const FIRST = [{ name: "CVE-2026-34197", value: "6.2.3 fixed", state: "same" }, { name: "CVE-2026-45505", value: "6.2.3 affected", state: "differs" }, { name: "Fixed now", value: "6.2.6", state: "same" }] as const;

/** The home page opens with the news: the latest on this device, or one real case. One tap gets new news. */
export function HomeNews() {
  const client = useQueryClient();
  const ready = useReady();
  const navigate = useNavigate();
  const [starting, setStarting] = useState(false);
  const runs = useRuns();
  const kept = useRemembered();
  const result = useResult(lastNews(runs));
  const feed = useFeed();
  const news = (result?.fixes ?? []).filter((item) => !feed.some((f) => f.key === item.id && f.away));
  const of = result && kept.marks?.run === result.run_id ? kept.marks.of : {};
  const n = news.map((item) => ({ item, matches: matchesIn(item, kept) })).filter(({ matches }) => matches.length > 0).toSorted((a, b) => placeOf(a.matches) - placeOf(b.matches))[0]?.item ?? news.find((item) => of[item.id] && of[item.id]?.state !== "known") ?? news[0];
  const busy = runs.some(isActive);
  async function start() {
    setStarting(true);
    try {
      const reply = busy ? null : await startRun({ data: { question: "", nuggets: { cve: null } } });
      if (reply && !reply.ok) toast.error(PROBLEM[reply.problem]);
      await client.invalidateQueries({ queryKey: ["runs"] });
      await navigate({ to: "/nuggets" });
    } catch {
      toast.error(PROBLEM.backend_unavailable);
    } finally {
      setStarting(false);
    }
  }
  return (
    <section aria-label="Nuggets" className="sil-case-reader sil-news-card">
      {n ? <NewsTop n={n} title={LEVELS.find(([level]) => level === n.level)?.[1] ?? "News"} mark={of[n.id]} /> : (
        <>
          <div className="sil-reader-heading"><p className="sil-section-tag">Nuggets</p><p className="sil-section-tag">Real case</p></div>
          <Drawing records={FIRST} />
          <h2 className="mt-4 text-lg leading-snug font-semibold">Updated Apache ActiveMQ to 6.2.3? It is still open to a later CVE.</h2>
          <SeverityScale rating="High (8.8)" className="mt-2.5" />
        </>
      )}
      <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-2">
        <button type="button" disabled={starting || !ready} onClick={() => void start()} className="press inline-flex min-h-12 cursor-pointer items-center gap-2 rounded-lg action px-5 text-[15px] font-semibold disabled:opacity-65">Get the news <ArrowRight size={17} aria-hidden="true" /></button>
        {n && <Link to="/nuggets" className="inline-flex min-h-11 items-center text-sm font-medium underline underline-offset-4">Read this one</Link>}
      </div>
      {n && result ? <ReadAt at={result.observed_at} className="mt-3" /> : <p className="mt-3 text-xs text-muted-foreground">{result ? (result.fixes?.length ? "You put away the latest news. This is an earlier case." : "Your last check found no news. This is an earlier case.") : "Each check reads the sources at that moment."}</p>}
    </section>
  );
}
