import { FullValue } from "./AuditDetails";
import { ChevronDown, ExternalLink } from "lucide-react";
import { useEffect, useState } from "react";

import { formatMoment } from "@/lib/sil.format";
import type { Evidence } from "@/lib/sil.schema";
import { isDigest } from "@/lib/sil.summary";
import { CopyButton, ExpandSearch } from "./controls";

const PAGE = 20;

type ItemProps = { e: Evidence; highlighted: boolean; number: string | undefined; shown: string | undefined; proof: boolean };

function EvidenceItem({ e, highlighted, number, shown, proof }: ItemProps) {
  const [open, setOpen] = useState(highlighted);
  const expanded = open || proof;
  // A long value is recorded as its digest. The value read back from the capture is shown; the digest stays under audit proof.
  const readableValue = isDigest(e.recorded_value) && shown && !isDigest(shown) ? shown : null;
  const rows: [string, string | null][] = [
    ["Version timestamp", e.version_at],
    ["Retrieved", e.retrieved_at],
    ["Fixed commit", e.commit ?? "Not available: the source may have changed since"],
    ["Capture SHA-256", e.sha256],
    ["Full value SHA-256", e.value_sha256 ?? null],
    ["Recorded value", readableValue ? e.recorded_value : null],
    ["Locator", e.locator],
  ];
  return (
    <li id={`evidence-${e.ref}`} className={`min-w-0 scroll-mt-36 border-t bg-background ${highlighted ? "border-foreground" : ""}`}>
      <button type="button" aria-expanded={expanded} onClick={() => setOpen(!open)} className="grid w-full cursor-pointer grid-cols-[minmax(0,1fr)_auto] items-center gap-3 py-3 text-left hover:bg-secondary">
        <span className="min-w-0">
          <span className="block text-sm font-medium">
            {number && <span className="mr-1.5 font-mono text-[13px]">{number}</span>}
            {e.field_label} <span className="font-normal text-muted-foreground">at</span> {e.publisher}
          </span>
          <span className="mt-0.5 block break-words font-mono text-xs text-muted-foreground">
            {e.record} · {(readableValue ?? e.recorded_value).slice(0, 90)}
            {highlighted && " · the value you selected"}
          </span>
        </span>
        <ChevronDown className={`size-4 shrink-0 text-muted-foreground transition-transform ${expanded ? "rotate-180" : ""}`} aria-hidden="true" />
      </button>
      {expanded && (
        <div className="animate-in pb-3 fade-in duration-300">
          <p className="rounded-xl bg-secondary p-2.5 font-mono text-xs leading-relaxed break-words whitespace-pre-wrap">{e.value_display ?? readableValue ?? e.recorded_value}</p>
          <FullValue evidence={e} />
          {e.fragment && (
            <blockquote className="mt-2 rounded-xl border p-2.5 font-mono text-xs leading-relaxed break-words">
              <span className="mb-1 block font-sans text-[11px] font-semibold tracking-wide text-muted-foreground uppercase">Context in the source</span>…{e.fragment}…
            </blockquote>
          )}
          <dl className="mt-2.5 space-y-1 text-xs">
            {rows.map(([name, value]) =>
              value ? (
                <div key={name} className="grid grid-cols-[7.5rem_minmax(0,1fr)] gap-2">
                  <dt className="text-muted-foreground">{name}</dt>
                  <dd className="font-mono break-all">{name.startsWith("Version") || name === "Retrieved" ? `${value} (${formatMoment(value) ?? value})` : value}</dd>
                </div>
              ) : null,
            )}
          </dl>
          <div className="mt-3 flex flex-wrap gap-1.5">
            {e.sha256 && (
              <CopyButton text={e.sha256} label="Copy SHA-256" done="SHA-256 copied">
                SHA-256
              </CopyButton>
            )}
            <CopyButton text={e.source_url} label="Copy the source link" done="Link copied">
              Link
            </CopyButton>
            <a href={e.source_url} target="_blank" rel="noopener noreferrer" className="press inline-flex h-9 items-center gap-1.5 rounded-lg border border-input bg-card px-3.5 text-[13px] font-medium hover:bg-accent">
              <ExternalLink className="size-3.5" aria-hidden="true" />
              Exact source
              <span className="sr-only">
                {" "}
                for {e.field_label.toLowerCase()} at {e.publisher}, opens in a new window
              </span>
            </a>
          </div>
        </div>
      )}
    </li>
  );
}

type ListProps = { evidence: Evidence[]; numbers: Map<string, string>; values: Map<string, string>; selected: string | undefined; proof: boolean };

/** The evidence ledger: every recorded value with its number, source, timestamps and checksum. */
export function EvidenceList({ evidence, numbers, values, selected, proof }: ListProps) {
  const [needle, setNeedle] = useState("");
  const [limit, setLimit] = useState(PAGE);
  const term = needle.trim().toLowerCase();
  const chosen = evidence.find((e) => e.ref === selected);
  const matches = evidence.filter((e) => e !== chosen && (!term || `${numbers.get(e.ref) ?? ""} ${e.publisher} ${e.field_label} ${e.record} ${e.recorded_value} ${values.get(e.ref) ?? ""}`.toLowerCase().includes(term)));
  const shown = matches.slice(0, limit);

  useEffect(() => {
    if (selected) document.getElementById(`evidence-${selected}`)?.scrollIntoView({ block: "center" });
  }, [selected]);

  return (
    <div>
      <div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3">
        <ExpandSearch value={needle} onChange={setNeedle} label="Search the evidence" placeholder="Search by source, field or ID" />
        <p className="text-sm text-muted-foreground" role="status">
          {term ? `${matches.length} of ${evidence.length}` : `${evidence.length} items`}
        </p>
      </div>
      <ul className="mt-3 grid grid-cols-[minmax(0,1fr)] gap-2">
        {chosen && <EvidenceItem key={`${chosen.ref}-selected`} e={chosen} highlighted number={numbers.get(chosen.ref)} shown={values.get(chosen.ref)} proof={proof} />}
        {shown.map((e) => (
          <EvidenceItem key={e.ref} e={e} highlighted={false} number={numbers.get(e.ref)} shown={values.get(e.ref)} proof={proof} />
        ))}
      </ul>
      {matches.length === 0 && !chosen && <p className="mt-4 text-sm">Nothing matches this search.</p>}
      {matches.length > limit && (
        <button type="button" onClick={() => setLimit(limit + PAGE)} className="press mt-3 h-10 w-full cursor-pointer rounded-lg border border-input bg-card text-sm font-medium hover:bg-accent">
          Show {Math.min(PAGE, matches.length - limit)} more
        </button>
      )}
    </div>
  );
}
