import { ChevronDown, ExternalLink } from "lucide-react";
import { useEffect, useState } from "react";

import { formatMoment } from "@/lib/sil.format";
import type { Evidence } from "@/lib/sil.schema";
import { CopyButton, ExpandSearch } from "./controls";

const PAGE = 20;

function EvidenceItem({ e, highlighted, number }: { e: Evidence; highlighted: boolean; number: string | undefined }) {
  const [open, setOpen] = useState(highlighted);
  const rows: [string, string | null, boolean][] = [
    ["Wat de bron meldde", e.recorded_value, true],
    ["Versie van", formatMoment(e.version_at), false],
    ["Opgehaald op", formatMoment(e.retrieved_at), false],
    ["Vaste bronversie", e.commit ?? "Niet beschikbaar: de bron kan sindsdien zijn gewijzigd", Boolean(e.commit)],
    ["Controlegetal (SHA-256), aanvullend", e.sha256, true],
  ];
  return (
    <li id={`bewijs-${e.ref}`} className={`scroll-mt-24 rounded-2xl border bg-card ${highlighted ? "border-foreground" : ""}`}>
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className="grid w-full cursor-pointer grid-cols-[minmax(0,1fr)_auto] items-center gap-3 rounded-2xl p-4 text-left"
      >
        <span className="min-w-0">
          <span className="block font-medium">
            {number && <span className="mr-1.5 font-mono text-[13px]">{number}</span>}
            {e.field_label} <span className="font-normal text-muted-foreground">bij</span> {e.publisher}
          </span>
          <span className="mt-0.5 block truncate font-mono text-xs text-muted-foreground">
            {e.record}
            {highlighted && " · hoort bij de waarde die je koos"}
          </span>
        </span>
        <ChevronDown className={`size-5 shrink-0 text-muted-foreground transition-transform ${open ? "rotate-180" : ""}`} aria-hidden="true" />
      </button>
      {open && (
        <div className="animate-in px-4 pb-4 fade-in duration-300">
          {e.fragment && <blockquote className="rounded-xl bg-secondary p-3 font-mono text-xs leading-relaxed">…{e.fragment}…</blockquote>}
          <dl className="mt-3 space-y-2 text-sm">
            {rows.map(([name, value, mono]) =>
              value ? (
                <div key={name}>
                  <dt className="text-xs text-muted-foreground">{name}</dt>
                  <dd className={mono ? "font-mono text-[13px] leading-relaxed" : ""}>{value}</dd>
                </div>
              ) : null,
            )}
          </dl>
          <div className="mt-4 flex flex-wrap gap-1.5">
            {e.sha256 && (
              <CopyButton text={e.sha256} label="Kopieer SHA-256" done="SHA-256 gekopieerd">
                SHA-256
              </CopyButton>
            )}
            <CopyButton text={e.source_url} label="Kopieer de link naar de bron" done="Link gekopieerd">
              Link
            </CopyButton>
            <a
              href={e.source_url}
              target="_blank"
              rel="noopener noreferrer"
              className="press inline-flex h-9 items-center gap-1.5 rounded-full border border-input bg-card px-3.5 text-[13px] font-medium hover:bg-accent"
            >
              <ExternalLink className="size-3.5" aria-hidden="true" />
              Exacte bron
              <span className="sr-only">
                {" "}
                voor {e.field_label.toLowerCase()} bij {e.publisher}, opent in een nieuw venster
              </span>
            </a>
          </div>
        </div>
      )}
    </li>
  );
}

export function EvidenceList({ evidence, numbers, selected }: { evidence: Evidence[]; numbers: Map<string, string>; selected: string | undefined }) {
  const [needle, setNeedle] = useState("");
  const [limit, setLimit] = useState(PAGE);
  const term = needle.trim().toLowerCase();
  const chosen = evidence.find((e) => e.ref === selected);
  const matches = evidence.filter(
    (e) => e !== chosen && (!term || `${e.publisher} ${e.field_label} ${e.record} ${e.recorded_value}`.toLowerCase().includes(term)),
  );
  const shown = matches.slice(0, limit);

  useEffect(() => {
    if (selected) document.getElementById(`bewijs-${selected}`)?.scrollIntoView({ block: "center" });
  }, [selected]);

  return (
    <div>
      <p className="max-w-2xl text-sm leading-relaxed text-muted-foreground">
Elk bewijsstuk heeft een vast nummer, een link naar de bron en de datum. Het controlegetal is een aanvulling: het vervangt de bron niet.
      </p>
      <div className="mt-4 grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3">
        <ExpandSearch value={needle} onChange={setNeedle} label="Zoek in het bewijs" placeholder="Zoek op bron of nummer" />
        <p className="text-sm text-muted-foreground" role="status">
          {term ? `${matches.length} van ${evidence.length}` : `${evidence.length} stuks`}
        </p>
      </div>
      <ul className="mt-4 grid gap-2">
        {chosen && <EvidenceItem key={`${chosen.ref}-gekozen`} e={chosen} highlighted number={numbers.get(chosen.ref)} />}
        {shown.map((e) => (
          <EvidenceItem key={e.ref} e={e} highlighted={false} number={numbers.get(e.ref)} />
        ))}
      </ul>
      {matches.length === 0 && !chosen && <p className="mt-6 text-sm">Niets gevonden met dit zoekwoord.</p>}
      {matches.length > limit && (
        <button
          type="button"
          onClick={() => setLimit(limit + PAGE)}
          className="press mt-4 h-11 w-full cursor-pointer rounded-full border border-input bg-card text-sm font-medium hover:bg-accent"
        >
          Toon er nog {Math.min(PAGE, matches.length - limit)} (van {matches.length - limit})
        </button>
      )}
    </div>
  );
}
