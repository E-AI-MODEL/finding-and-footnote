import { Link } from "@tanstack/react-router";
import { ArrowRight, ChevronDown, ExternalLink, FileSearch, Search } from "lucide-react";
import { useState } from "react";

import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { copyText } from "@/lib/sil.actions";
import { diffParts, findIdentifiers, formatMoment, panelLabel } from "@/lib/sil.format";
import { RESULT } from "@/lib/sil.labels";
import { readable, type Readable } from "@/lib/sil.readable";
import type { Comparison, Panel } from "@/lib/sil.schema";
import { fieldLabel } from "@/lib/sil.summary";
import { CopyButton } from "./controls";

const pill = "press inline-flex h-9 items-center gap-1.5 rounded-full border border-input bg-card px-3.5 text-[13px] font-medium hover:bg-accent";

const MARK = "rounded-sm bg-brand-soft px-0.5 font-semibold text-foreground underline decoration-brand decoration-2 underline-offset-2";

export function ResultBadge({ result }: { result: Comparison["result"] }) {
  const r = RESULT[result];
  const strong = r.sign === "≠";
  return (
    <span className={`inline-flex h-7 shrink-0 items-center gap-1.5 rounded-full border px-2.5 text-xs font-semibold ${strong ? "border-brand bg-brand-soft text-brand" : "border-input bg-secondary"}`}>
      <span aria-hidden="true" className="font-mono">
        {r.sign}
      </span>
      {r.text}
    </span>
  );
}

/** A record identifier you can act on: copy it or start a new research on it. */
export function RecordChip({ record }: { record: string }) {
  const researchable = findIdentifiers(record).used.length > 0;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger className="press inline-flex h-7 cursor-pointer items-center gap-1 rounded-full border border-input bg-card pr-1.5 pl-2.5 font-mono text-xs font-medium hover:bg-accent">
        {record}
        <ChevronDown className="size-3" aria-hidden="true" />
        <span className="sr-only">: acties</span>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="min-w-56 rounded-2xl p-1.5">
        <DropdownMenuItem className="h-10 rounded-xl px-3" onSelect={() => void copyText(record, `${record} gekopieerd`)}>
          Kopieer {record}
        </DropdownMenuItem>
        {researchable && (
          <DropdownMenuItem asChild className="h-10 rounded-xl px-3">
            <Link to="/" search={{ q: record }}>
              <Search aria-hidden="true" />
              Stel een vraag over dit nummer
            </Link>
          </DropdownMenuItem>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

const MANY = 5;

/** Version data a source publishes as code, shown as lines; the source's own text is one tap away. */
function ReadableValue({ data, raw }: { data: Readable; raw: string }) {
  const [all, setAll] = useState(false);
  const [source, setSource] = useState(false);
  const rows = all ? data.rows : data.rows.slice(0, MANY);
  const toggle = "cursor-pointer text-[13px] font-medium underline underline-offset-2";
  return (
    <div>
      {source ? (
        <p className="font-mono text-xs leading-relaxed">{raw}</p>
      ) : (
        <ul className="space-y-2.5">
          {rows.map((row, i) => (
            <li key={`${row.title}-${String(i)}`} className="text-sm leading-relaxed">
              {row.title && <span className="block font-medium">{row.title}</span>}
              {row.lines.map((line) => (
                <span key={line} className="block font-mono text-[13px] text-muted-foreground">
                  {line}
                </span>
              ))}
            </li>
          ))}
        </ul>
      )}
      {data.cut && !source && (all || data.rows.length <= MANY) && (
        <p className="mt-2 text-[13px] text-muted-foreground">De bron noemt er meer dan hier past. Open de bron voor de hele lijst.</p>
      )}
      <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1">
        {!source && data.rows.length > MANY && (
          <button type="button" onClick={() => setAll(!all)} aria-expanded={all} className={toggle}>
            {all ? "Toon minder" : `Toon alle ${data.rows.length}`}
          </button>
        )}
        <button type="button" onClick={() => setSource(!source)} aria-pressed={source} className={toggle}>
          {source ? "Toon leesbaar" : "Toon zoals de bron het schrijft"}
        </button>
      </div>
    </div>
  );
}

function Value({ panel, other, mark }: { panel: Panel; other: Panel | undefined; mark: boolean }) {
  const [open, setOpen] = useState(false);
  const data = panel.value_present ? readable(panel.value, panel.channel) : null;
  if (data) return <ReadableValue data={data} raw={panel.value} />;
  const long = panel.value.length > 220;
  const shown = long && !open ? `${panel.value.slice(0, 220)}…` : panel.value;
  let body = <>{shown}</>;
  if (mark && other && !long && other.value.length <= 220 && panel.value_present && other.value_present) {
    const parts = diffParts(panel.value, other.value);
    // Values that share little are marked whole: "true" against "false" is one difference, not "tru".
    const shared = parts.head.length + parts.tail.length;
    if (parts.midA && shared < panel.value.length / 2) {
      body = <mark className={MARK}>{panel.value}</mark>;
    } else if (parts.midA) {
      body = (
        <>
          {parts.head}
          <mark className={MARK}>{parts.midA}</mark>
          {parts.tail}
        </>
      );
    }
  }
  return (
    <div>
      <p className={`font-mono text-sm leading-relaxed ${panel.value_present ? "" : "text-muted-foreground italic"}`}>{body}</p>
      {long && (
        <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} className="mt-1.5 cursor-pointer text-[13px] font-medium underline underline-offset-2">
          {open ? "Toon minder" : "Toon de volledige waarde"}
        </button>
      )}
    </div>
  );
}

function PanelView({ panel, label, other, mark, runId, number }: { panel: Panel; label: string; other: Panel | undefined; mark: boolean; runId: string; number: string | undefined }) {
  const dates = [
    ["Eerst gepubliceerd", formatMoment(panel.published_at)],
    ["Versie van", formatMoment(panel.effective_at)],
    ["Opgehaald", formatMoment(panel.observed_at)],
  ].filter((entry): entry is [string, string] => entry[1] !== null);
  return (
    <div className="flex min-w-0 flex-col rounded-2xl border bg-background p-4">
      <p className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">{label}</p>
      <p className="mt-0.5 font-medium">{panel.publisher}</p>
      <div className="mt-3 flex-1">
        <Value panel={panel} other={other} mark={mark} />
      </div>
      <p className="mt-3 text-xs leading-relaxed text-muted-foreground">
        {dates.length > 0 ? dates.map(([name, value]) => `${name} ${value}`).join(" · ") : "Geen datum bekend"}
      </p>
      <div className="mt-3 flex flex-wrap gap-1.5">
        {panel.value_present && <CopyButton text={panel.value} label={`Kopieer de waarde bij ${panel.publisher}`} done="Waarde gekopieerd" />}
        {panel.evidence_ref && (
          <Link to="/onderzoek/$id" params={{ id: runId }} search={{ tab: "bewijs", ref: panel.evidence_ref }} className={pill}>
            <FileSearch className="size-3.5" aria-hidden="true" />
            Bewijs{number ? ` ${number}` : ""}
            <span className="sr-only"> voor de waarde bij {panel.publisher}</span>
          </Link>
        )}
        <a href={panel.url} target="_blank" rel="noopener noreferrer" className={pill}>
          <ExternalLink className="size-3.5" aria-hidden="true" />
          Bron
          <span className="sr-only">
            {" "}
            {panel.publisher} openen in een nieuw venster
          </span>
        </a>
      </div>
    </div>
  );
}

export function ComparisonView({ comparison: c, runId, numbers }: { comparison: Comparison; runId: string; numbers: Map<string, string> }) {
  const mark = c.result === "changed" || c.result === "different";
  const cols = c.panels.length === 2 ? "md:grid-cols-2" : c.panels.length === 3 ? "md:grid-cols-3" : "md:grid-cols-2";
  const notes = [c.timing, c.freshness ? `${c.freshness}.` : null, ...c.notes].filter((note): note is string => Boolean(note));
  return (
    <article id={c.id} className="scroll-mt-20 rounded-3xl border bg-card p-4 sm:p-6" aria-labelledby={`${c.id}-titel`}>
      <header className="flex flex-wrap items-start justify-between gap-x-3 gap-y-2">
        <h3 id={`${c.id}-titel`} className="text-lg leading-snug font-semibold [overflow-wrap:normal]">
          {fieldLabel(c.field, c.field_label)}
        </h3>
        <ResultBadge result={c.result} />
      </header>
      <div className="mt-2 flex flex-wrap items-center gap-x-2.5 gap-y-1.5 text-sm text-muted-foreground">
        <RecordChip record={c.record} />
        {c.relation.directed ? (
          <span className="inline-flex items-center gap-1">
            <ArrowRight className="size-3.5" aria-hidden="true" />
            {c.relation.label}
          </span>
        ) : (
          <span>Alleen vergeleken; overdracht niet aangetoond</span>
        )}
        {c.relation.directed && c.relation.documentation && (
          <a href={c.relation.documentation} target="_blank" rel="noopener noreferrer" className="underline underline-offset-2">
            onderbouwing van deze relatie
          </a>
        )}
      </div>
      {c.statement && <p className="mt-3 text-[15px] leading-relaxed">{c.statement}</p>}
      <div className={`mt-4 grid grid-cols-1 gap-3 ${cols}`}>
        {c.panels.map((panel, i) => (
          <PanelView
            key={`${panel.role}-${panel.publisher}`}
            panel={panel}
            label={panelLabel(c.kind, panel.role, i)}
            other={c.panels.length === 2 ? c.panels[1 - i] : undefined}
            mark={mark}
            runId={runId}
            number={panel.evidence_ref ? numbers.get(panel.evidence_ref) : undefined}
          />
        ))}
      </div>
      {c.analysis?.shared_versions && (
        <div className="mt-4 grid grid-cols-[minmax(0,1fr)_auto] items-start gap-3 text-sm">
          <p>
            <span className="font-medium">Versies die alle bronnen noemen: </span>
            <span className="font-mono">{c.analysis.shared_versions.join(", ") || "geen"}</span>
          </p>
          {c.analysis.shared_versions.length > 0 && (
            <CopyButton text={c.analysis.shared_versions.join(", ")} label="Kopieer deze versies" done="Versies gekopieerd" />
          )}
        </div>
      )}
      {notes.length > 0 && (
        <details className="group mt-4 text-sm">
          <summary className="inline-flex h-9 cursor-pointer list-none items-center gap-1.5 rounded-full px-1 font-medium [&::-webkit-details-marker]:hidden">
            <ChevronDown className="size-4 transition-transform group-open:rotate-180" aria-hidden="true" />
            Toelichting ({notes.length})
          </summary>
          <ul className="mt-1 space-y-1.5 pl-6 leading-relaxed text-muted-foreground">
            {notes.map((note) => (
              <li key={note}>{note}</li>
            ))}
          </ul>
        </details>
      )}
    </article>
  );
}
