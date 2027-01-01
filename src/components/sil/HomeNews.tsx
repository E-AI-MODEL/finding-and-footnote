import { safeUrl } from "@/lib/sil.report";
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
import { Sheet } from "./ResearchDial";
import { FindingFilters, useWindow } from "./FindingFilters";
import { TakeCard } from "./TakeCard";
import { newsCard } from "@/lib/sil.cards";
import { clearView, facets } from "@/lib/sil.window";
import { Drawing } from "./RecordTrail";
import { SeverityScale } from "./SeverityScale";
import { ReadAt } from "./ReadAt";
import { isFresh, useShared } from "@/lib/sil.shared";
import { useReady } from "@/lib/sil.ready";

const link = "inline-flex min-h-11 items-center text-sm font-medium underline underline-offset-4";

const SHOWN = 4; // about one phone screen

/** One item in the words of the digest. Closed it says what and how bad; open it says what to do and who says so. */
function Item({
  n,
  mark,
  featured,
  open,
}: {
  featured: boolean;
  open: () => void;
  n: News;
  mark: Mark | undefined;
}) {
  const p = inPlain(n);
  const says = n.effect ? effectLines(n.effect)[0] : null;
  return (
    <li>
      <Disclosure
        label={
          featured ? (
            "Summary and severity"
          ) : (
            <span className="block py-1">
              <span className="block text-base font-semibold break-words">
                {p.about}
                {mark && mark.state !== "known" && (
                  <span className="text-sm text-[var(--dossier-red)]">
                    {" "}
                    · {mark.state === "new" ? "New" : "Changed"}
                  </span>
                )}
              </span>
              <span className="mt-0.5 block text-[15px] leading-snug font-normal">{p.text}</span>
              <SeverityScale rating={n.rating} className="mt-2" />
            </span>
          )
        }
      >
        <div className="space-y-3 text-[15px] leading-relaxed break-words">
          {featured && <SeverityScale rating={n.rating} />}
          {p.what && <p className="text-muted-foreground">{p.what}</p>}
          {says && (
            <p>
              <span className="block font-semibold">What can happen</span>
              {says}
            </p>
          )}
          <p>
            <span className="block font-semibold">Ask your team</span>
            {p.ask}
          </p>
          {n.trail && (
            <div className="border-t pt-2">
              <p className="font-semibold">Who says what</p>
              <div className="mx-auto max-w-md">
                <Drawing records={n.trail} />
              </div>
            </div>
          )}
          <button type="button" className={link} onClick={open}>
            View details
          </button>{" "}
          <Link to="/trace" search={{ q: n.record }} className={link}>
            Look up {n.record}
          </Link>
        </div>
      </Disclosure>
    </li>
  );
}

/** The home page opens with news of at most twelve hours old: from this device, or from the check that the project runs every two hours. Without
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
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 60_000);
    return () => window.clearInterval(timer);
  }, []);
  const freshShared = shared.data && isFresh(shared.data.at, now) ? shared.data : null;
  const own =
    result &&
    isFresh(result.observed_at, now) &&
    (!freshShared || Date.parse(result.observed_at) >= Date.parse(freshShared.at))
      ? result
      : null;
  const other = own ? null : freshShared;
  const news = (own?.fixes ?? other?.news ?? []).filter(
    (item) => !feed.some((f) => f.key === item.id && f.away),
  );
  const of = own && kept.marks?.run === own.run_id ? kept.marks.of : {};
  const n =
    news
      .map((item) => ({ item, matches: matchesIn(item, kept) }))
      .filter(({ matches }) => matches.length > 0)
      .toSorted((a, b) => placeOf(a.matches) - placeOf(b.matches))[0]?.item ??
    news.find((item) => of[item.id] && of[item.id]?.state !== "known") ??
    news[0];
  const at = own?.observed_at ?? other?.at;
  const busy = runs.some(isActive);
  async function start() {
    setStarting(true);
    try {
      const reply = busy
        ? null
        : await startRun({ data: { question: "", nuggets: { cve: null } } });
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
  const hits = asked
    ? all.filter(
        (item) =>
          [item.record, ...(item.records ?? [])].includes(name.toUpperCase()) ||
          matchesIn(item, { software: [{ name, on: true }], packages: NOTHING.packages }).length >
            0,
      )
    : [];
  const [detail, setDetail] = useState<string | null>(null);
  const [group, setGroup] = useState("All");
  const filters = useWindow(hits.length > 0 ? hits : all, now);
  const unread = feed.filter((item) => item.unread && !item.away).length;
  const list = filters.items.filter(
    (item) =>
      group === "All" ||
      (group === "Alerts"
        ? item.level === "alert"
        : group === "Following"
          ? matchesIn(item, kept).length > 0
          : group === "Changes"
            ? of[item.id]?.state === "changed"
            : item.level === "single"),
  );
  const current = list.find((item) => item.id === detail);
  const lead = list[0];
  const items = (part: News[]) => (
    <ul className="sil-home-items">
      {part.map((item) => (
        <Item
          key={item.id}
          featured={item === lead}
          open={() => setDetail(item.id)}
          n={item}
          mark={of[item.id]}
        />
      ))}
    </ul>
  );
  return (
    <section aria-labelledby="home-news" className="panel">
      <div className="panel-head">
        <h2 id="home-news" className="text-base font-semibold">
          {hits.length > 0 ? `Findings: ${name}` : "Latest findings"}
        </h2>
        <span className="sil-section-tag">
          {own ? "This device" : other ? "Shared check" : "Nuggets"}
        </span>
      </div>
      <div className="panel-body">
        {asked && (
          <p role="status" className={hits.length > 0 ? "sr-only" : "pb-2 text-sm"}>
            {hits.length > 0
              ? `${hits.length} in the news about ${name}`
              : `Nothing about “${name}” in this list. Tap Look up to search the sources.`}
          </p>
        )}
        {!n && (
          <p className="sil-home-empty" role="status">
            {shared.isPending ? "Loading findings…" : "No recent findings loaded."}
          </p>
        )}
        {unread > 0 && (
          <Link to="/feed" className={link}>
            {unread} new in your feed
          </Link>
        )}
        {n && at && <ReadAt at={at} className="mb-2" />}
        <FindingFilters state={filters} />
        {n && (
          <>
            <div className="sil-picks" aria-label="Finding type">
              {["All", "Alerts", "Changes", "One source", "Following"].map((g) => (
                <button
                  type="button"
                  key={g}
                  aria-pressed={group === g}
                  onClick={() => setGroup(g)}
                >
                  {g}
                </button>
              ))}
            </div>
            {lead ? (
              <button type="button" className="sil-feature" onClick={() => setDetail(lead.id)}>
                <small>
                  {lead.record} · {lead.level}
                </small>
                <strong>{inPlain(lead).about}</strong>
                <span>{inPlain(lead).text}</span>
                {lead.trail && <Drawing records={lead.trail} />}
                <span className="flex items-center justify-between font-semibold">
                  View details <ArrowRight size={18} />
                </span>
              </button>
            ) : (
              <p className="py-3" role="status">
                {group === "Changes"
                  ? "No changes marked on this device."
                  : group === "Following"
                    ? "No matches for remembered software."
                    : "No matching findings."}{" "}
                <button
                  type="button"
                  className="underline"
                  onClick={() => {
                    filters.change(clearView);
                    setGroup("All");
                  }}
                >
                  Reset
                </button>
              </p>
            )}
            {current && at && (
              <Sheet title={current.record} compact onClose={() => setDetail(null)}>
                <h2 className="text-xl font-semibold">{inPlain(current).about}</h2>
                <p>{inPlain(current).text}</p>
                {current.trail && <Drawing records={current.trail} />}
                <SeverityScale rating={current.rating} />
                <p className="my-3 text-sm">{current.said}</p>
                <p className="my-3">{current.do}</p>
                <Disclosure label="Timeline and sources">
                  {current.steps.map((s) => (
                    <div key={s.sha256 + s.at} className="my-3">
                      <time>{s.at}</time>
                      <p>{s.text}</p>
                      {safeUrl(s.url) && (
                        <a
                          href={s.url}
                          className="underline"
                          target="_blank"
                          rel="noopener noreferrer"
                        >
                          Original record ↗
                        </a>
                      )}
                    </div>
                  ))}
                </Disclosure>
                <Disclosure label="Record fields">
                  <p>Sector keywords · {facets(current).Sector.join(", ")}</p>
                  <pre className="text-xs whitespace-pre-wrap wrap-anywhere">
                    {JSON.stringify(current, null, 2)}
                  </pre>
                </Disclosure>
                <TakeCard
                  card={() => newsCard(current, at)}
                  id={current.id}
                  name={current.record}
                />
                <Link to="/trace" search={{ q: current.record }} className="sil-apply">
                  Signal Trace
                </Link>
              </Sheet>
            )}
            {items(list.slice(0, SHOWN))}
          </>
        )}
        {list.length > SHOWN && (
          <Disclosure label={`${list.length - SHOWN} more`}>{items(list.slice(SHOWN))}</Disclosure>
        )}
        <div className={`flex flex-wrap items-center gap-x-5 gap-y-2 ${n ? "border-t pt-3" : ""}`}>
          <button
            type="button"
            disabled={starting || !ready}
            onClick={() => void start()}
            className="press inline-flex min-h-11 cursor-pointer items-center gap-2 rounded-lg action px-4 text-sm font-semibold disabled:opacity-65"
          >
            {n ? "Check again now" : "Get the news"} <ArrowRight size={16} aria-hidden="true" />
          </button>
          {n && own && (
            <Link to="/nuggets" className={link}>
              Open in Nuggets
            </Link>
          )}
        </div>
      </div>
    </section>
  );
}
