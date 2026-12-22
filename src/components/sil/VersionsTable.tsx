import { useState } from "react";

import { FullValue } from "./AuditDetails";
import type { Comparison, Evidence } from "@/lib/sil.schema";
import { versionRows } from "@/lib/sil.summary";
import { CopyButton } from "./controls";

const LIMIT = 8;
const toggle = "cursor-pointer text-[13px] font-medium underline underline-offset-2";

/** Affected versions of every source in one table, in readable ranges. The raw data of the whole block is one switch away. */
export function VersionsTable({ comparison: c, evidence }: { comparison: Comparison; evidence?: Map<string, Evidence> }) {
  const [all, setAll] = useState(false);
  const [raw, setRaw] = useState(false);
  const rows = versionRows(c);
  const shown = all ? rows : rows.slice(0, LIMIT);
  const shared = c.analysis?.shared_versions ?? [];
  const cut = rows.some((row) => row.cut);
  return (
    <div>
      {raw ? (
        <ul className="grid gap-2">
          {c.panels.map((panel) => (
            <li key={`${panel.role}-${panel.publisher}`} className="rounded-xl border bg-card p-3">
              <p className="text-[13px] font-medium">{panel.publisher}</p>
              <p className="mt-1 font-mono text-xs leading-relaxed break-all">{panel.value}</p>
              <FullValue evidence={panel.evidence_ref ? evidence?.get(panel.evidence_ref) : undefined} />
            </li>
          ))}
        </ul>
      ) : (
        <div className="overflow-x-auto rounded-2xl border bg-card">
          <table className="w-full min-w-[30rem] text-left text-[13px]">
            <thead className="border-b text-xs text-muted-foreground">
              <tr>
                <th scope="col" className="px-3 py-2 font-medium">Source</th>
                <th scope="col" className="px-3 py-2 font-medium">Affected range</th>
                <th scope="col" className="px-3 py-2 font-medium">Fixed in</th>
                <th scope="col" className="px-3 py-2 font-medium">Date</th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {shown.map((row, i) => (
                <tr key={`${row.source}-${row.product}-${row.range}-${String(i)}`} className="align-top">
                  <td className="px-3 py-2">
                    <a href={row.url} target="_blank" rel="noopener noreferrer" className="font-medium underline underline-offset-2">
                      {row.source}
                      <span className="sr-only"> (opens in a new window)</span>
                    </a>
                  </td>
                  <td className="px-3 py-2">
                    <span className="font-mono break-words">{row.range}</span>
                    {row.product && <span className="block text-xs text-muted-foreground">{row.product}</span>}
                  </td>
                  <td className="px-3 py-2 font-mono">{row.fixed || "–"}</td>
                  <td className="px-3 py-2 whitespace-nowrap text-muted-foreground">{row.date ?? "–"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1">
        {!raw && rows.length > LIMIT && (
          <button type="button" onClick={() => setAll(!all)} aria-expanded={all} className={toggle}>
            {all ? "Show fewer" : `Show all ${rows.length} rows`}
          </button>
        )}
        <button type="button" onClick={() => setRaw(!raw)} aria-pressed={raw} className={toggle}>
          {raw ? "Readable table" : "Raw JSON"}
        </button>
      </div>
      {cut && !raw && <p className="mt-2 text-[13px] text-muted-foreground">One or more sources list more than fits here. Open Raw JSON for the complete captured value where available.</p>}
      <div className="mt-3 grid grid-cols-[minmax(0,1fr)_auto] items-start gap-3 text-sm">
        <p>
          <span className="font-medium">Version strings present in every source representation: </span>
          <span className="font-mono">{shared.join(", ") || "none"}</span>
        </p>
        {shared.length > 0 && <CopyButton text={shared.join(", ")} label="Copy these versions" done="Versions copied" />}
      </div>
      <ul className="mt-2 space-y-1 text-xs leading-relaxed text-muted-foreground">
        {c.notes.map((note) => (
          <li key={note}>{note}</li>
        ))}
      </ul>
    </div>
  );
}
