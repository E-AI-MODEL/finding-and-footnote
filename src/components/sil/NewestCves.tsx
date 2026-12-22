import { useQuery } from "@tanstack/react-query";

import { formatLocal } from "@/lib/sil.format";
import { newestSchema } from "@/lib/sil.themes";

async function readNewest() {
  const reply = await fetch("/api/newest");
  if (!reply.ok) throw new Error("newest");
  return newestSchema.parse(await reply.json());
}

/** The last identifiers the CVE Program published, ready to trace. A suggestion, not a finding. */
export function NewestCves({ disabled, onPick }: { disabled: boolean; onPick: (query: string) => void }) {
  const newest = useQuery({ queryKey: ["newest-cves"], queryFn: readNewest, staleTime: 10 * 60_000, retry: false });
  const data = newest.data;
  return (
    <section aria-labelledby="newest-title" className="mt-9 bg-background">
      <div className="flex items-baseline justify-between gap-3 border-b border-foreground pb-2">
        <h2 id="newest-title" className="text-sm font-medium">{data?.kind === "updated" ? "Latest changed CVEs" : "Latest published CVEs"}</h2>
        {data && <span className="text-xs text-muted-foreground">CVE Program, {formatLocal(data.at)}</span>}
      </div>
      {newest.isPending && <p className="py-3 text-sm text-muted-foreground">Reading the CVE Program list…</p>}
      {newest.isError && <p className="py-3 text-sm text-muted-foreground">The CVE Program list is unreachable right now. You can still search for an ID yourself.</p>}
      {data && (
        <>
          <ul>
            {data.items.map((item) => (
              <li key={item.cve} className="border-b">
                <button type="button" disabled={disabled} onClick={() => onPick(item.cve)} className="block min-h-11 w-full cursor-pointer py-2.5 text-left hover:bg-accent disabled:cursor-not-allowed disabled:opacity-45">
                  <span className="block font-mono text-[13px] font-medium">{item.cve}</span>
                  <span className="block truncate text-[13px] text-muted-foreground">{item.title ?? "No title in the record"}</span>
                </button>
              </li>
            ))}
          </ul>
          <p className="mt-2 text-xs leading-relaxed text-muted-foreground">
            {data.total > data.items.length && `${data.total} in the last update. `}A new CVE is often in one source only. Trace it now and save the result, so you can compare it with a later check.
          </p>
        </>
      )}
    </section>
  );
}
