import { ChevronDown, SlidersHorizontal } from "lucide-react";
import { useEffect, useState } from "react";
import { z } from "zod";
import { toast } from "sonner";
import {
  clearView,
  dimensions,
  facets,
  sectorNames,
  selectNews,
  viewSchema,
  type View,
  type Dimension,
} from "@/lib/sil.window";
import type { News } from "@/lib/sil.news";
import { duration, hourly, Sheet, Wheel } from "./ResearchDial";

const views = z.array(z.object({ name: z.string().max(50), view: viewSchema })).max(30);
const savedKey = "sil:views:v1";
const activeKey = "sil:current-view";
function load<T>(key: string, schema: z.ZodType<T>, fallback: T): T {
  try {
    return schema.safeParse(JSON.parse(localStorage.getItem(key) ?? "null")).data ?? fallback;
  } catch {
    return fallback;
  }
}
export function useWindow(news: News[], now: number) {
  const [view, setView] = useState(clearView);
  useEffect(() => {
    setView(load(activeKey, viewSchema, clearView));
  }, []);
  const change = (v: View) => {
    setView(v);
    try {
      localStorage.setItem(activeKey, JSON.stringify(v));
    } catch {
      toast.error("Filters apply to this page only");
    }
  };
  return { ...selectNews(news, view, now), view, change, news, now };
}
type Key = Dimension | "Time" | "Views";
const keys = ["Time", ...dimensions] as const;
const hours = [0, ...hourly];
const period = (h: number) => (h ? duration(h) : "All");
function label(v: View, k: Key) {
  if (k === "Views") return "Views";
  if (k === "Time") return period(v.hours);
  return v[k].length > 1 ? v[k].length + " selected" : (v[k][0] ?? "All");
}
export function FindingFilters({ state }: { state: ReturnType<typeof useWindow> }) {
  const { view, change, news, now, items, previous, undated, start, end } = state;
  const [key, setKey] = useState<Key | null>(null);
  const [draft, setDraft] = useState(view);
  const [name, setName] = useState("");
  const [saved, setSaved] = useState<z.infer<typeof views>>([]);
  const dim = key && key !== "Time" && key !== "Views" ? key : null;
  const values = dim
    ? [
        "All",
        ...new Set([
          ...view[dim],
          ...(dim === "Sector" ? sectorNames : []),
          ...news.flatMap((n) => facets(n)[dim]),
        ]),
      ]
    : hours.map(period);
  const [index, setIndex] = useState(0);
  function pick(i: number) {
    setIndex(i);
    setDraft(
      dim
        ? { ...draft, [dim]: i ? [values[i]] : [] }
        : { ...draft, hours: hours[i] ?? 0, ...(!i ? { offset: 0, compare: false } : {}) },
    );
  }
  function toggle(k: Dimension, v: string) {
    const selected = draft[k];
    const next = selected.includes(v) ? selected.filter((x) => x !== v) : [...selected, v];
    setDraft({ ...draft, [k]: next });
    setIndex(Math.max(0, values.indexOf(next.at(-1) ?? "All")));
  }
  function store(next: typeof saved) {
    try {
      localStorage.setItem(savedKey, JSON.stringify(views.parse(next)));
      setSaved(next);
      setName("");
    } catch {
      toast.error("Could not save this view. Limit: 30 views.");
    }
  }
  const preview = selectNews(news, draft, now);
  // Compute each product or sector count once, even for long lists of affected packages.
  const available = dim ? selectNews(news, { ...draft, [dim]: [] }, now).items : [];
  const counts = new Map<string, number>();
  if (dim)
    for (const n of available)
      for (const tag of facets(n)[dim]) counts.set(tag, (counts.get(tag) ?? 0) + 1);
  return (
    <div className="sil-filters">
      <div className="sil-filter-row">
        {[...keys, "Views" as const].map((k) => (
          <button
            type="button"
            key={k}
            aria-label={k + " · " + label(view, k)}
            onClick={() => {
              setDraft(view);
              setSaved(load(savedKey, views, []));
              setIndex(
                k === "Time"
                  ? Math.max(0, hours.indexOf(view.hours))
                  : k === "Views"
                    ? 0
                    : view[k].length
                      ? 1
                      : 0,
              );
              setKey(k);
            }}
          >
            {k === "Views" ? (
              <SlidersHorizontal size={18} />
            ) : (
              <>
                <small>
                  {k}
                  <ChevronDown size={12} />
                </small>
                <strong>{label(view, k)}</strong>
              </>
            )}
          </button>
        ))}
      </div>
      {(view.hours > 0 || dimensions.some((k) => view[k].length > 0)) && (
        <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
          <span>
            {items.length} of {news.length} findings{" "}
            {view.compare && "· Previous period: " + previous.length}
          </span>
          <button type="button" className="min-h-11 underline" onClick={() => change(clearView)}>
            Reset
          </button>
        </div>
      )}
      {view.hours > 0 && (
        <p className="text-xs text-muted-foreground">
          {new Date(start).toLocaleString("en-GB")} – {new Date(end).toLocaleString("en-GB")} ·
          Local time. Loaded records only.{" "}
          {undated > 0 && undated + " without exact times excluded."}
        </p>
      )}
      {view.compare && previous.length > 0 && (
        <details>
          <summary>Previous period</summary>
          {previous.map((n) => (
            <p key={n.id}>
              {n.record} · {n.title}
            </p>
          ))}
        </details>
      )}
      {key && (
        <Sheet title={key} onClose={() => setKey(null)}>
          {key === "Views" ? (
            <>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (name.trim())
                    store([
                      ...saved.filter((v) => v.name !== name.trim()),
                      { name: name.trim(), view },
                    ]);
                }}
              >
                <input
                  aria-label="View name"
                  className="w-full rounded-xl border p-3"
                  maxLength={50}
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="View name"
                />
                <button className="sil-apply" type="submit">
                  Save current filters
                </button>
              </form>
              {saved.map((v) => (
                <div key={v.name} className="flex justify-between border-b py-3">
                  <button
                    type="button"
                    className="flex-1 text-left wrap-anywhere"
                    onClick={() => {
                      change(v.view);
                      setKey(null);
                    }}
                  >
                    {v.name}
                    <small className="block">{keys.map((k) => label(v.view, k)).join(" · ")}</small>
                  </button>
                  <button type="button" onClick={() => store(saved.filter((x) => x !== v))}>
                    Remove
                  </button>
                </div>
              ))}
              <button
                type="button"
                className="my-4 underline"
                onClick={() => {
                  change(clearView);
                  setKey(null);
                }}
              >
                Reset filters
              </button>
            </>
          ) : (
            <>
              <Wheel
                label={key}
                values={values}
                index={index}
                change={pick}
                counts={
                  dim
                    ? values.map((v, i) => (i ? (counts.get(v) ?? 0) : available.length))
                    : hours.map((h) => selectNews(news, { ...draft, hours: h }, now).items.length)
                }
              />
              <p className="my-2 text-center text-sm" role="status">
                {preview.items.length} matching findings
                {draft.compare && " · " + preview.previous.length + " in previous period"}
              </p>
              {dim ? (
                <>
                  <p className="text-xs text-muted-foreground">
                    {dim === "Sector"
                      ? "Sector words in the record. A mention does not establish exposure."
                      : dim === "Product"
                        ? "Names supplied by the records."
                        : "Record types and topic words."}{" "}
                    Select multiple below.
                  </p>
                  <div className="sil-picks">
                    {values.map((v, i) => (
                      <button
                        type="button"
                        key={i + v}
                        aria-pressed={i ? draft[dim].includes(v) : !draft[dim].length}
                        onClick={() => (i ? toggle(dim, v) : pick(0))}
                      >
                        {v}
                      </button>
                    ))}
                  </div>
                </>
              ) : (
                <>
                  <div className="sil-picks">
                    {[0, 1, 3, 6, 12, 24, 72, 168, 720].map((h) => (
                      <button
                        type="button"
                        key={h}
                        aria-pressed={draft.hours === h}
                        onClick={() => pick(hours.indexOf(h))}
                      >
                        {period(h)}
                      </button>
                    ))}
                  </div>
                  {draft.hours > 0 && (
                    <>
                      <label className="block py-3">
                        End · {draft.offset ? draft.offset + " hours ago" : "Now"}
                        <input
                          className="block w-full"
                          type="range"
                          min={0}
                          max={720}
                          step={1}
                          value={draft.offset}
                          onChange={(e) => setDraft({ ...draft, offset: e.target.valueAsNumber })}
                        />
                      </label>
                      <div className="flex justify-between">
                        <label>
                          <input
                            type="checkbox"
                            checked={draft.compare}
                            onChange={(e) => setDraft({ ...draft, compare: e.target.checked })}
                          />{" "}
                          Compare previous period
                        </label>
                        <button type="button" onClick={() => setDraft({ ...draft, offset: 0 })}>
                          Now
                        </button>
                      </div>
                    </>
                  )}
                  <p className="my-3 text-xs">
                    Event times in loaded records only. A wider period does not fetch more data.
                  </p>
                </>
              )}
              <button
                type="button"
                className="sil-apply sticky bottom-0"
                onClick={() => {
                  change(draft);
                  setKey(null);
                }}
              >
                Apply
              </button>
            </>
          )}
        </Sheet>
      )}
    </div>
  );
}
