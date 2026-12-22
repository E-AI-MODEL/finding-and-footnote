import { useQuery } from "@tanstack/react-query";

import { Panel } from "./PageHero";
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
    <Panel id="newest-title" title={data?.kind === "updated" ? "Latest changed CVEs" : "Latest published CVEs"} aside={data && `CVE Program, ${formatLocal(data.at)}`}>
      {newest.isPending && <p className="text-sm text-muted-foreground">Reading the CVE Program list…</p>}
      {newest.isError && <p className="text-sm text-muted-foreground">The CVE Program list is unreachable right now. You can still search for an ID yourself.</p>}
      {data && (
        <>
          <ul className="grid gap-2 sm:grid-cols-2">
            {data.items.map((item) => (
              <li key={item.cve} className="min-w-0">
                <button type="button" disabled={disabled} onClick={() => onPick(item.cve)} className="tile block min-h-11 w-full cursor-pointer !py-2.5 text-left hover:border-input hover:bg-accent disabled:cursor-not-allowed disabled:opacity-45">
                  <span className="block font-mono text-[13px] font-medium">{item.cve}</span>
                  <span className="block break-words text-[13px] text-muted-foreground">{item.title ?? "No title in the record"}</span>
                </button>
              </li>
            ))}
          </ul>
          <p className="mt-3 text-xs leading-relaxed text-muted-foreground">
            {data.total > data.items.length && `${data.total} in the last update. `}A new CVE is often in one source only. Trace it now and save the result, so you can compare it with a later check.
          </p>
        </>
      )}
    </Panel>
  );
}
