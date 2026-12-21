import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { ChevronDown } from "lucide-react";
import { useState } from "react";

import { GlideBar } from "@/components/sil/controls";
import { getRunResult } from "@/lib/sil.engine";
import { followUps, formatMoment } from "@/lib/sil.format";
import { BROAD, RANSOMWARE, THEMES, trendingSchema, type Suggestion } from "@/lib/sil.themes";
import { cn } from "@/lib/utils";

async function readTrending() {
  const reply = await fetch("/api/trending");
  if (!reply.ok) throw new Error("trending");
  return trendingSchema.parse(await reply.json());
}

const CHIP = "press glass-surface inline-flex min-h-11 cursor-pointer items-center rounded-full border px-4 py-1.5 text-left text-sm hover:bg-accent/50 disabled:cursor-not-allowed disabled:opacity-45";

/** Two levels: a theme filters the available subfilters; choosing one starts that bounded search. */
export function Suggestions({ themeKey, lastId, disabled, onPick }: { themeKey: string; lastId: string | null; disabled: boolean; onPick: (query: string) => void }) {
  const trending = useQuery({ queryKey: ["trending"], queryFn: readTrending, staleTime: 30 * 60_000, retry: false });
  const last = useQuery({
    queryKey: ["result", lastId, "suggestions"],
    queryFn: () => getRunResult({ data: { id: lastId ?? "" } }),
    enabled: lastId !== null,
    staleTime: 60_000,
  });
  const finding = last.data?.ok ? last.data.data.finding : null;
  const own: Suggestion[] = finding ? followUps(finding.scope).slice(0, 6) : [];
  const tabs = [
    { key: "now", name: "Actively exploited" },
    ...(own.length > 0 ? [{ key: "yours", name: "Follow-ups" }] : []),
    ...THEMES.map(({ key, name }) => ({ key, name })),
  ];
  const active = tabs.some((t) => t.key === themeKey) ? themeKey : "now";
  const theme = THEMES.find((t) => t.key === active);
  const hint =
    active === "now"
      ? "Recently added to the CISA catalog of known exploited vulnerabilities."
      : active === "yours"
        ? "Follow-up queries for your latest result."
        : (theme?.hint ?? "");
  const sources = active === "now" ? ["CISA KEV"] : (theme?.sources ?? []);
  const items: (Suggestion & { note?: string })[] =
    active === "now"
      ? [...(trending.data ?? []).map((t) => ({ label: t.name, query: t.cve, note: `${t.cve} · added ${formatMoment(t.added) ?? t.added}` })), RANSOMWARE, BROAD]
      : active === "yours"
        ? own
        : (theme?.items ?? []);

  // Closed until asked for, so the start page fits one screen; a chosen topic in the address opens it.
  const [open, setOpen] = useState(themeKey !== "now");
  const activeName = tabs.find((t) => t.key === active)?.name ?? "Suggestions";

  return (
    <details aria-label="Topics and filters" className="group mt-3" open={open} onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary className="press glass-surface flex h-11 cursor-pointer list-none items-center justify-between gap-3 rounded-full border px-4 text-sm font-medium [&::-webkit-details-marker]:hidden">
        Browse topics &amp; filters
        <ChevronDown className="size-4 shrink-0 text-muted-foreground transition-transform group-open:rotate-180" aria-hidden="true" />
      </summary>
      <h2 className="mt-4 px-1 text-sm font-semibold">1. Pick a topic</h2>
      <GlideBar activeKey={`${active}:${tabs.length}`} className="mt-1 flex flex-wrap gap-1 py-1">
        {tabs.map((t) => (
          <Link
            key={t.key}
            to="/"
            replace
            search={(prev) => ({ ...prev, theme: t.key === "now" ? undefined : t.key })}
            aria-current={t.key === active ? "true" : undefined}
            data-glide={t.key === active ? "on" : "off"}
            className={cn(
              "press inline-flex h-11 cursor-pointer items-center rounded-full px-4 text-sm font-medium whitespace-nowrap",
              t.key === active ? "text-foreground" : "text-muted-foreground hover:text-foreground",
            )}
          >
            {t.name}
          </Link>
        ))}
      </GlideBar>
      <h3 className="mt-4 px-1 text-sm font-semibold">2. Pick a filter <span className="font-normal text-muted-foreground">in {activeName}</span></h3>
      <p className="mt-2 px-1 text-[13px] leading-relaxed text-muted-foreground">{hint}</p>
      {sources.length > 0 && (
        <p className="mt-1 px-1 font-mono text-xs leading-relaxed text-muted-foreground">
          {sources.length > 1 ? "Sources" : "Source"}: {sources.join(" · ")}
        </p>
      )}
      {active === "now" && trending.isPending && (
        <div aria-hidden="true" className="mt-3 flex flex-wrap gap-2">
          {[40, 52, 36].map((width) => (
            <span key={width} className="skeleton h-11 rounded-full" style={{ width: `${width}%` }} />
          ))}
        </div>
      )}
      {active === "now" && trending.isError && (
        <p className="mt-3 px-1 text-[13px] text-muted-foreground">The CISA catalog is unreachable right now.</p>
      )}
      <ul aria-label={`Filters in ${activeName}`} className="mt-3 flex flex-wrap gap-2">
        {items.map((item) => (
          <li key={item.query} className="max-w-full">
            <button type="button" disabled={disabled} onClick={() => onPick(item.query)} className={cn(CHIP, item.note ? "flex-col items-start gap-0 rounded-2xl" : item.label === item.query && "font-mono")}>
              <span>{item.label}</span>
              {item.note && <span className="font-mono text-xs text-muted-foreground">{item.note}</span>}
            </button>
          </li>
        ))}
      </ul>
    </details>
  );
}
