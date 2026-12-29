import { useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "@tanstack/react-router";
import { ArrowRight } from "lucide-react";
import { useEffect, useState } from "react";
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
import { isFresh, useShared } from "@/lib/sil.shared";
import { useReady } from "@/lib/sil.ready";

const link = "inline-flex min-h-11 items-center text-sm font-medium underline underline-offset-4";

/** The home page opens with news of at most twelve hours old: from this device, or from the check that the project runs every six hours. Without
 * either there is no card, only the button. No example ever takes its place. */
export function HomeNews() {
  const client = useQueryClient();
  const ready = useReady();
  const navigate = useNavigate();
  const [starting, setStarting] = useState(false);
  const runs = useRuns();
  const kept = useRemembered();
  const result = useResult(lastNews(runs));
  const feed = useFeed();
  const shared = useShared();
  // A page that stays open also lets a card go when it gets too old.
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => { const timer = window.setInterval(() => setNow(Date.now()), 60_000); return () => window.clearInterval(timer); }, []);
  const own = result && isFresh(result.observed_at, now) ? result : null;
  const other = !own && shared.data && isFresh(shared.data.at, now) ? shared.data : null;
  const news = (own?.fixes ?? other?.news ?? []).filter((item) => !feed.some((f) => f.key === item.id && f.away));
  const of = own && kept.marks?.run === own.run_id ? kept.marks.of : {};
  const n = news.map((item) => ({ item, matches: matchesIn(item, kept) })).filter(({ matches }) => matches.length > 0).toSorted((a, b) => placeOf(a.matches) - placeOf(b.matches))[0]?.item ?? news.find((item) => of[item.id] && of[item.id]?.state !== "known") ?? news[0];
  const at = own?.observed_at ?? other?.at;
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
          <div className="sil-reader-heading"><p className="sil-section-tag">Nuggets</p></div>
          <h2 className="mt-4 text-lg leading-snug font-semibold">{shared.isPending ? "Getting the latest news" : "See what changed in the last three days"}</h2>
        </>
      )}
      <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-2">
        <button type="button" disabled={starting || !ready} onClick={() => void start()} className="press inline-flex min-h-12 cursor-pointer items-center gap-2 rounded-lg action px-5 text-[15px] font-semibold disabled:opacity-65">Get the news <ArrowRight size={17} aria-hidden="true" /></button>
        {n && own && <Link to="/nuggets" className={link}>Read this one</Link>}
        {n && other && <Link to="/trace" search={{ q: n.record }} className={link}>Check it yourself</Link>}
      </div>
      {n && at ? <ReadAt at={at} className="mt-3" /> : <p className="mt-3 text-xs text-muted-foreground">Each check reads the sources at that moment.</p>}
    </section>
  );
}
