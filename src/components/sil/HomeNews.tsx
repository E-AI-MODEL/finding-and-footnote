import { useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "@tanstack/react-router";
import { ArrowRight } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "sonner";

import { startRun } from "@/lib/sil.engine";
import { useFeed } from "@/lib/sil.feed";
import { isActive, PROBLEM } from "@/lib/sil.labels";
import { lastNews, useResult, useRuns } from "@/lib/sil.latest";
import { effectLines } from "@/lib/sil.effect";
import type { Mark } from "@/lib/sil.known";
import type { News } from "@/lib/sil.news";
import { inPlain } from "@/lib/sil.words";
import { matchesIn, placeOf } from "@/lib/sil.mine";
import { NOTHING, useRemembered } from "@/lib/sil.remember";
import { Disclosure } from "./Disclosure";
import { Drawing } from "./RecordTrail";
import { SeverityScale } from "./SeverityScale";
import { ReadAt } from "./ReadAt";
import { isFresh, useShared } from "@/lib/sil.shared";
import { useReady } from "@/lib/sil.ready";

const link = "inline-flex min-h-11 items-center text-sm font-medium underline underline-offset-4";

const SHOWN = 4;      // about one phone screen

/** One item in the words of the digest. Closed it says what and how bad; open it says what to do and who says so. */
function Item({ n, mark }: { n: News; mark: Mark | undefined }) {
  const p = inPlain(n);
  const says = n.effect ? effectLines(n.effect)[0] : null;
  return (
    <li>
      <Disclosure label={
        <span className="block py-1">
          <span className="block text-base font-semibold break-words">{p.about}{mark && mark.state !== "known" && <span className="text-sm text-[var(--dossier-red)]"> · {mark.state === "new" ? "New" : "Changed"}</span>}</span>
          <span className="mt-0.5 block text-[15px] leading-snug font-normal">{p.text}</span>
          <SeverityScale rating={n.rating} className="mt-2" />
        </span>
      }>
        <div className="space-y-3 text-[15px] leading-relaxed break-words">
          {p.what && <p className="text-muted-foreground">{p.what}</p>}
          {says && <p><span className="block font-semibold">What can happen</span>{says}</p>}
          <p><span className="block font-semibold">Ask your team</span>{p.ask}</p>
          {n.trail && <div className="border-t pt-2"><p className="font-semibold">Who says what</p><div className="mx-auto max-w-md"><Drawing records={n.trail} /></div></div>}
          <Link to="/trace" search={{ q: n.record }} className={link}>Look up {n.record}</Link>
        </div>
      </Disclosure>
    </li>
  );
}

/** The home page opens with news of at most twelve hours old: from this device, or from the check that the project runs every six hours. Without
 * either there is no list, only the button. No example ever takes its place. */
export function HomeNews({ typed = "" }: { typed?: string }) {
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
  const all = n ? [n, ...news.filter((item) => item !== n)] : [];
  // What somebody types is held against the news at once, by the same rule as Remember. It is not kept and starts nothing.
  const name = typed.trim();
  const asked = name.length >= 3 && all.length > 0;
  const hits = asked ? all.filter((item) => [item.record, ...(item.records ?? [])].includes(name.toUpperCase()) || matchesIn(item, { software: [{ name, on: true }], packages: NOTHING.packages }).length > 0) : [];
  const list = hits.length > 0 ? hits : all;
  const items = (part: News[]) => <ul className="sil-home-items">{part.map((item) => <Item key={item.id} n={item} mark={of[item.id]} />)}</ul>;
  return (
    <section aria-labelledby="home-news" className="panel">
      <div className="panel-head"><h2 id="home-news" className="text-base font-semibold">{hits.length > 0 ? `Findings: ${name}` : "Latest findings"}</h2><span className="sil-section-tag">Last 3 days</span></div>
      <div className="panel-body">
        {asked && <p role="status" className={hits.length > 0 ? "sr-only" : "pb-2 text-sm"}>{hits.length > 0 ? `${hits.length} in the news about ${name}` : `Nothing about “${name}” in this list. Tap Look up to search the sources.`}</p>}
        {!n && <p className="sil-home-empty" role="status">{shared.isPending ? "Loading findings…" : "No recent findings loaded."}</p>}
        {n && items(list.slice(0, SHOWN))}
        {list.length > SHOWN && <Disclosure label={`${list.length - SHOWN} more`}>{items(list.slice(SHOWN))}</Disclosure>}
        <div className={`flex flex-wrap items-center gap-x-5 gap-y-2 ${n ? "border-t pt-3" : ""}`}>
          <button type="button" disabled={starting || !ready} onClick={() => void start()} className="press inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-lg action px-4 text-sm font-semibold disabled:opacity-65">{n ? "Check again now" : "Get the news"} <ArrowRight size={16} aria-hidden="true" /></button>
          {n && own && <Link to="/nuggets" className={link}>Open in Nuggets</Link>}
        </div>
        {n && at && <ReadAt at={at} className="mt-2" />}
      </div>
    </section>
  );
}
