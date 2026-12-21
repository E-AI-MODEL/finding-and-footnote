import { useQuery } from "@tanstack/react-query";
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

/** Things to search for, by theme: what is new on the CISA list right now, the visitor's own last result, and every subject the service knows. */
export function Suggestions({ lastId, disabled, onPick }: { lastId: string | null; disabled: boolean; onPick: (query: string) => void }) {
  const [tab, setTab] = useState("nu");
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
    { key: "nu", name: "Actief misbruikt" },
    ...(own.length > 0 ? [{ key: "jij", name: "Vervolgonderzoek" }] : []),
    ...THEMES.map(({ key, name }) => ({ key, name })),
  ];
  const active = tabs.some((t) => t.key === tab) ? tab : "nu";
  const theme = THEMES.find((t) => t.key === active);
  const hint =
    active === "nu"
      ? "Recent toegevoegd aan de CISA-lijst van actief misbruikte kwetsbaarheden."
      : active === "jij"
        ? "Vervolgvragen bij je laatste resultaat."
        : (theme?.hint ?? "");
  const sources = active === "nu" ? ["CISA KEV"] : (theme?.sources ?? []);
  const items: (Suggestion & { note?: string })[] =
    active === "nu"
      ? [...(trending.data ?? []).map((t) => ({ label: t.name, query: t.cve, note: `${t.cve} · toegevoegd op ${formatMoment(t.added) ?? t.added}` })), RANSOMWARE, BROAD]
      : active === "jij"
        ? own
        : (theme?.items ?? []);

  return (
    <section aria-label="Suggesties" className="mt-3">
      <GlideBar activeKey={`${active}:${tabs.length}`} className="no-scrollbar -mx-4 flex gap-1 overflow-x-auto px-4 py-1 sm:mx-0 sm:flex-wrap sm:px-0">
        {tabs.map((t) => (
          <button
            key={t.key}
            type="button"
            aria-pressed={t.key === active}
            data-glide={t.key === active ? "on" : "off"}
            onClick={() => setTab(t.key)}
            className={cn(
              "press h-11 shrink-0 cursor-pointer rounded-full px-4 text-sm font-medium whitespace-nowrap",
              t.key === active ? "text-foreground" : "text-muted-foreground hover:text-foreground",
            )}
          >
            {t.name}
          </button>
        ))}
      </GlideBar>
      <p className="mt-2 px-1 text-[13px] leading-relaxed text-muted-foreground">{hint}</p>
      {sources.length > 0 && (
        <p className="mt-1 px-1 font-mono text-xs leading-relaxed text-muted-foreground">
          {sources.length > 1 ? "Bronnen" : "Bron"}: {sources.join(" · ")}
        </p>
      )}
      {active === "nu" && trending.isPending && (
        <div aria-hidden="true" className="mt-3 flex flex-wrap gap-2">
          {[40, 52, 36].map((width) => (
            <span key={width} className="skeleton h-11 rounded-full" style={{ width: `${width}%` }} />
          ))}
        </div>
      )}
      {active === "nu" && trending.isError && (
        <p className="mt-3 px-1 text-[13px] text-muted-foreground">De CISA-lijst is op dit moment niet bereikbaar.</p>
      )}
      <ul aria-label={tabs.find((t) => t.key === active)?.name ?? "Suggesties"} className="mt-3 flex flex-wrap gap-2">
        {items.map((item) => (
          <li key={item.query} className="max-w-full">
            <button type="button" disabled={disabled} onClick={() => onPick(item.query)} className={cn(CHIP, item.note ? "flex-col items-start gap-0 rounded-2xl" : item.label === item.query && "font-mono")}>
              <span>{item.label}</span>
              {item.note && <span className="font-mono text-xs text-muted-foreground">{item.note}</span>}
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}
