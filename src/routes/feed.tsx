import { createFileRoute, Link } from "@tanstack/react-router";
import { useEffect, useState } from "react";

import { PeriodDial } from "@/components/sil/ResearchDial";
import { ExportPage } from "@/components/sil/AuditDetails";
import { FeedCard } from "@/components/sil/FeedCard";
import { PageHero } from "@/components/sil/PageHero";
import { allRead, FEED_DAYS, useFeed, type FeedItem } from "@/lib/sil.feed";
import { formatMoment } from "@/lib/sil.format";
import { EVERY, remember, remembered, useRemembered } from "@/lib/sil.remember";

const ABOUT = "What came in, newest first, and every card you kept. It stays on this device.";
const VIEWS = [["all", "Everything"], ["kept", "Kept"]] as const;
type View = (typeof VIEWS)[number][0];
const SHOWN = 20;

export const Route = createFileRoute("/feed")({
  head: () => ({ meta: [{ title: "Your feed | SIL Explorer" }, { name: "description", content: ABOUT }, { name: "robots", content: "noindex" }] }),
  component: Feed,
});

const dayOf = (item: FeedItem) => formatMoment(item.at.slice(0, 10)) ?? item.at.slice(0, 10);
const byDay = (items: FeedItem[]) => [...new Set(items.map(dayOf))].map((day) => ({ day, part: items.filter((item) => dayOf(item) === day) }));
const link = "inline-flex min-h-11 items-center font-medium underline underline-offset-4";

function Empty({ view, every }: { view: View; every: number }) {
  return (
    <div className="panel panel-working text-[15px] leading-relaxed">
      <p>{view === "kept" ? "You kept no card yet. Tap Keep on any card, in every function, and it stays here." : "Nothing came in yet."}</p>
      {view === "all" && <p className="mt-1">{every > 0 ? "New items show here after the next check." : "Let Nuggets look by itself, and new items show here."}</p>}
      <p className="mt-1 flex flex-wrap gap-x-5"><Link to="/nuggets" className={link}>Get the news</Link>{view === "all" && every === 0 && <Link to="/remember" className={link}>Look by itself</Link>}</p>
    </div>
  );
}

const Cards = ({ part, cross }: { part: FeedItem[]; cross: boolean }) => <ul className="space-y-5">{part.map((item) => <FeedCard key={item.key} item={item} cross={cross} />)}</ul>;

function Feed() {
  const feed = useFeed();
  const items = feed.filter((item) => item.kept || !item.away);
  const inView = { all: items.filter((item) => !item.away), kept: items.filter((item) => item.kept) };
  const { every } = useRemembered();
  const [view, setView] = useState<View>("all");
  const [more, setMore] = useState(false);
  // What was unread when the page opened stays marked while somebody reads.
  const [fresh, setFresh] = useState<ReadonlySet<string>>(new Set());
  useEffect(() => {
    const unread = feed.filter((item) => item.unread).map((item) => item.key);
    if (unread.length === 0) return;
    setFresh((had) => new Set([...had, ...unread]));
    void allRead();
  }, [feed]);
  const { unread } = useRemembered();
  useEffect(() => { if (remembered().unread !== null) remember({ unread: null }); }, [unread]);

  const [collection,setCollection]=useState("");
  const names=[...new Set(inView.kept.flatMap(item=>item.collection?[item.collection]:[]))];
  const selected=view==="kept"&&names.includes(collection)?collection:"";
  const [hours,setHours]=useState(0);
  const [end,setEnd]=useState(0);
  const [offset,setOffset]=useState(0);
  const available=inView[view].filter(item=>!selected||item.collection===selected);
  const inPeriod=(before:number)=>available.filter(item=>{
    const age=(end-Date.parse(item.at))/3600000;
    return age>=before&&age<before+hours;
  });
  const chosen=hours?inPeriod(offset):available;
  const previous=hours?inPeriod(offset+hours):[];
  const [first, rest] = [chosen.filter((item) => fresh.has(item.key)), chosen.filter((item) => !fresh.has(item.key))];
  const shown = more ? rest : rest.slice(0, SHOWN);
  const often = EVERY.find(([hours]) => hours === every && hours > 0)?.[1].toLowerCase();
  return (
    <div>
      <PageHero title="Your feed"><p>{ABOUT}</p></PageHero>
      <div className="page-panels">
        <div>
          <div role="group" aria-label="What to show" className="grid grid-cols-2 divide-x divide-input overflow-hidden rounded-lg border border-input bg-card">
            {VIEWS.map(([id, label]) => <button key={id} type="button" aria-pressed={view === id} onClick={() => setView(id)} className={`min-h-12 cursor-pointer px-2 text-sm font-medium transition-colors ${view === id ? "chosen" : "hover:bg-accent"}`}>{label} ({inView[id].length})</button>)}
          </div>
          {items.length>0&&<details className="mt-3"><summary className="cursor-pointer">History · {hours?hours+" hours":"All dates"}</summary>
            <PeriodDial hours={hours} choose={h=>{setHours(h);setEnd(Date.now())}}/>
            {hours>0&&<>
              <label>End · {offset} hours ago<input className="block w-full" type="range" min={0} max={720} step={1} value={offset} onChange={e=>setOffset(e.target.valueAsNumber)}/></label>
              <p className="text-sm">{chosen.length} cards · {previous.length} in the previous period. Based on when cards entered this feed. Updated cards replace earlier versions.</p>
              <button type="button" className="min-h-11 underline" onClick={()=>{setHours(0);setOffset(0)}}>All dates</button>
            </>}
          </details>}
          <datalist id="sil-collections">{names.map(n=><option key={n} value={n}/>)}</datalist>
          {view==="kept"&&<label className="mt-3 block">Collection
            <select className="ml-2 max-w-full rounded-lg border p-2" value={selected} onChange={e=>setCollection(e.target.value)}>
              <option value="">All collections</option>
              {names.map(n=><option key={n}>{n}</option>)}
            </select>
          </label>}
          <p className="mt-2 text-sm text-muted-foreground">{often ? `Looks for news ${often}, while the site is open.` : "Looks for news only when you ask."} <Link to="/remember" className="underline underline-offset-4">Change</Link></p>
        </div>
        {hours>0&&chosen.length===0&&<p>No cards in this period.</p>}
        {!hours && chosen.length === 0 && <Empty view={view} every={every} />}
        {first.length > 0 && <section aria-label="New since you last looked"><p role="status" className="mb-3 text-[15px] font-semibold">{first.length} new since you last looked</p><Cards part={first} cross={view === "all"} /></section>}
        {byDay(shown).map(({ day, part }) => <section key={day} aria-label={day}><h2 className="mb-3 text-base font-semibold">{day}</h2><Cards part={part} cross={view === "all"} /></section>)}
        {rest.length > shown.length && <button type="button" onClick={() => setMore(true)} className="min-h-12 w-full cursor-pointer rounded-lg border border-input bg-card text-sm font-medium hover:bg-accent">Show {rest.length - shown.length} older</button>}
        {items.length > 0 && <ExportPage name="feed" data={{ schema: "sil-explorer/feed/v1", items:items.map(item=>({...item,collection:undefined})) }} label="Export this feed (raw JSON)" hint={`A card you kept stays until you let it go. The others go after ${FEED_DAYS} days.`} />}
      </div>
    </div>
  );
}
