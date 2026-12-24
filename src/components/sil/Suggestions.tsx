import * as Dialog from "@radix-ui/react-dialog";
import { useQuery } from "@tanstack/react-query";
import { ArrowRight, X } from "lucide-react";

import { formatMoment } from "@/lib/sil.format";
import { newestSchema, TOPICS, trendingSchema } from "@/lib/sil.themes";

async function readCisa() {
  const reply = await fetch("/api/trending");
  if (!reply.ok) throw new Error("CISA KEV unavailable");
  return trendingSchema.parse(await reply.json());
}

async function readNewest() {
  const reply = await fetch("/api/newest");
  if (!reply.ok) throw new Error("CVE Program unavailable");
  return newestSchema.parse(await reply.json());
}

type Row = { cve: string; label: string; source: string; detail: string | null };
type Actions = { disabled: boolean; onPick: (query: string) => void };

function RowList({ items, disabled, onPick, close = false }: Actions & { items: Row[]; close?: boolean }) {
  return (
    <ul className="border-t" aria-label="Recent vulnerability records">
      {items.map(({ cve, label, source, detail }) => {
        const button = (
          <button type="button" disabled={disabled} onClick={() => onPick(cve)}
            className="grid min-h-11 w-full cursor-pointer grid-cols-[minmax(0,1fr)_auto] items-center gap-3 px-1 py-2.5 text-left hover:bg-accent disabled:cursor-not-allowed disabled:opacity-50">
            <span className="min-w-0">
              <strong className="block break-words text-sm font-medium">{label}</strong>
              <span className="block break-words text-xs leading-relaxed text-muted-foreground">
                <span className="font-mono">{cve}</span> · {source}{detail && ` · ${detail}`}
              </span>
            </span>
            <ArrowRight size={15} className="text-brand" aria-hidden="true" />
          </button>
        );
        return <li key={cve} className="border-b">{close ? <Dialog.Close asChild>{button}</Dialog.Close> : button}</li>;
      })}
    </ul>
  );
}

export function Suggestions({ disabled, onPick }: Actions) {
  const cisa = useQuery({ queryKey: ["trending"], queryFn: readCisa, staleTime: 30 * 60_000, retry: false });
  const newest = useQuery({ queryKey: ["newest-cves"], queryFn: readNewest, staleTime: 10 * 60_000, retry: false });
  const kev: Row[] = (cisa.data ?? []).map(({ name, cve, added }) => ({
    label: name, cve, source: "CISA KEV", detail: `added ${formatMoment(added) ?? added}`,
  }));
  const cveStatus = newest.data?.kind === "updated" ? "updated" : "published";
  const updates: Row[] = (newest.data?.items ?? []).map(({ cve, title }) => ({
    label: title || "Published vulnerability record", cve, source: "CVE Program", detail: cveStatus,
  }));
  // Keep the first view short and give both live sources a place. Never use a title as the query.
  const rows = [...kev.slice(0, 1), ...updates.slice(0, 1), ...kev.slice(1), ...updates.slice(1)];
  const seen = new Set<string>();
  const unique = rows.filter(({ cve }) => {
    if (seen.has(cve)) return false;
    seen.add(cve);
    return true;
  });
  const pending = cisa.isPending || newest.isPending;

  return (
    <section className="mt-4" aria-labelledby="sil-recent-suggestions">
      <h2 id="sil-recent-suggestions" className="mb-1.5 text-sm font-semibold">Recent vulnerabilities</h2>
      {unique.length > 0 ? <RowList items={unique.slice(0, 3)} disabled={disabled} onPick={onPick} />
        : <p role="status" className="text-sm text-muted-foreground">
          {pending ? "Loading recent records…" : "No recent records available. You can still search above."}
        </p>}
      {unique.length > 0 && (cisa.isError || newest.isError) && (
        <p role="status" className="mt-2 text-xs text-muted-foreground">{cisa.isError ? "CISA KEV" : "CVE Program"} updates unavailable.</p>
      )}
      {unique.length > 3 && (
        <Dialog.Root>
          <Dialog.Trigger type="button" className="sil-choice-action cursor-pointer">
            More recent updates <span aria-hidden="true">→</span>
          </Dialog.Trigger>
          <Dialog.Portal>
            <Dialog.Overlay className="sil-menu-overlay" />
            <Dialog.Content className="sil-menu-drawer">
              <div className="sil-menu-head">
                <Dialog.Title className="text-xl font-semibold">Recent updates</Dialog.Title>
                <Dialog.Close type="button" className="sil-menu-button" aria-label="Close recent updates"><X size={20} aria-hidden="true" /></Dialog.Close>
              </div>
              <Dialog.Description className="mb-3 text-sm text-muted-foreground">Select a record to check it. These are source updates, not findings of information loss.</Dialog.Description>
              {newest.data && <p className="mb-2 text-xs text-muted-foreground">CVE Program list: {formatMoment(newest.data.at) ?? newest.data.at}</p>}
              <RowList items={unique} disabled={disabled} onPick={onPick} close />
            </Dialog.Content>
          </Dialog.Portal>
        </Dialog.Root>
      )}
      <h2 id="sil-topics" className="mt-6 text-sm font-semibold">No CVE number? Pick a topic</h2>
      <ul aria-labelledby="sil-topics" className="mt-2 flex flex-wrap gap-2">
        {TOPICS.map(({ label, query }) => (
          <li key={query}>
            <button type="button" disabled={disabled} onClick={() => onPick(query)}
              className="min-h-11 cursor-pointer rounded-lg border border-input bg-card px-3.5 text-sm font-medium hover:bg-accent disabled:cursor-not-allowed disabled:opacity-50">{label}</button>
          </li>
        ))}
      </ul>
      <p className="mt-2 text-xs leading-relaxed text-muted-foreground">“Exploited now” also answers “zero-day”. It checks what CISA lists as exploited; not every zero-day is on that list.</p>
    </section>
  );
}
