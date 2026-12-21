import { queryOptions, useQuery } from "@tanstack/react-query";
import { createFileRoute, Link, type ErrorComponentProps } from "@tanstack/react-router";
import { z } from "zod";

import { ChevronDown, Download, ExternalLink, Search, SlidersHorizontal } from "lucide-react";
import { useEffect, useRef, useState } from "react";

import { CopyButton, ExpandSearch, Notice } from "@/components/sil/controls";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useStartSearch } from "@/components/sil/Leads";
import { deliverFile } from "@/lib/sil.actions";
import { getHistory } from "@/lib/sil.engine";
import { caseMarkdown, caseRecheck, caseText, CATEGORY } from "@/lib/sil.history";
import type { History, HistoryFinding } from "@/lib/sil.schema";

const historyQuery = queryOptions({ queryKey: ["history"], queryFn: () => getHistory(), staleTime: 600_000 });

export const Route = createFileRoute("/eerder-onderzoek")({
  validateSearch: z.object({
    bron: z.string().optional(),
    type: z.string().optional(),
    status: z.string().optional(),
    id: z.string().optional(),
    geval: z.string().optional(),
  }),
  head: () => ({
    meta: [
      { title: "Eerder onderzoek | SIL Explorer" },
      { name: "description", content: "Gevallen die eerder zijn uitgezocht." },
      { property: "og:title", content: "Eerder onderzoek | SIL Explorer" },
      { property: "og:description", content: "Gevallen die eerder zijn uitgezocht." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  errorComponent: HistoryError,
  notFoundComponent: () => <p className="pt-16">Niet gevonden.</p>,
  component: HistoryPage,
});

function HistoryError({ error }: ErrorComponentProps) {
  console.error(error);
  return (
    <div className="pt-8">
      <Notice title="Niet geladen">Het archief kon niet worden geladen. Probeer het later opnieuw.</Notice>
    </div>
  );
}

const pill = "press inline-flex h-9 items-center gap-1.5 rounded-full border border-input bg-card px-3.5 text-[13px] font-medium hover:bg-accent";
const ALL = "alle";

function Filter({ label, value, options, onChange }: { label: string; value: string | undefined; options: [string, string][]; onChange: (value: string) => void }) {
  return (
    <div>
      <p className="mb-1 text-xs font-medium text-muted-foreground">{label}</p>
      <Select value={value ?? ALL} onValueChange={(next) => onChange(next === ALL ? "" : next)}>
        <SelectTrigger aria-label={label} className="h-11 rounded-full bg-card px-4 shadow-none">
          <SelectValue />
        </SelectTrigger>
        <SelectContent className="rounded-2xl">
          <SelectItem value={ALL}>Alle</SelectItem>
          {options.map(([id, text]) => (
            <SelectItem key={id} value={id}>
              {text}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  );
}

function HistoryCard({ f, dossier, chosen }: { f: HistoryFinding; dossier: History; chosen: boolean }) {
  const [open, setOpen] = useState(chosen);
  const [confirm, setConfirm] = useState(false);
  const search = useStartSearch();
  const card = useRef<HTMLLIElement>(null);
  const recheck = caseRecheck(f);
  const pdfUrl = dossier.pdf_url;
  useEffect(() => {
    if (chosen) card.current?.scrollIntoView({ block: "start" });
  }, [chosen]);
  return (
    <li ref={card} className="scroll-mt-24">
      <article aria-labelledby={`${f.id}-titel`} className="rounded-3xl border bg-card">
        <h2 id={`${f.id}-titel`}>
          <button
            type="button"
            aria-expanded={open}
            onClick={() => setOpen(!open)}
            className="grid w-full cursor-pointer grid-cols-[minmax(0,1fr)_auto] items-start gap-3 rounded-3xl p-4 text-left sm:p-5"
          >
            <span className="min-w-0">
              <span className="block text-xs font-semibold tracking-wide text-muted-foreground uppercase">
                <span className="font-mono">{f.id}</span> · {CATEGORY[f.category]}
              </span>
              <span lang="en" className="mt-1.5 block font-serif text-xl leading-snug font-semibold">
                {f.title}
              </span>
              <span className="mt-1.5 block text-sm text-muted-foreground">
                {f.kind_label} · {f.loss_type_label}
              </span>
            </span>
            <ChevronDown className={`mt-1 size-5 shrink-0 text-muted-foreground transition-transform ${open ? "rotate-180" : ""}`} aria-hidden="true" />
          </button>
        </h2>
        {open && (
          <div className="animate-in px-4 pb-5 fade-in duration-300 sm:px-5">
            <p lang="en" className="max-w-3xl leading-relaxed">
              {f.finding}
            </p>
            <dl className="mt-4 grid grid-cols-1 gap-2 text-sm sm:grid-cols-3">
              <div className="rounded-2xl bg-secondary p-3">
                <dt className="text-xs text-muted-foreground">Hoe zeker</dt>
                <dd lang="en" className="mt-0.5">
                  {f.evidence_status_label}
                </dd>
              </div>
              <div className="rounded-2xl bg-secondary p-3">
                <dt className="text-xs text-muted-foreground">Wie</dt>
                <dd lang="en" className="mt-0.5">
                  {f.parties.map((p) => `${p.name} (${p.role})`).join(", ")}
                </dd>
              </div>
              <div className="rounded-2xl bg-secondary p-3">
                <dt className="text-xs text-muted-foreground">Van wie naar wie</dt>
                <dd lang="en" className="mt-0.5">
                  {f.handoff}
                </dd>
              </div>
            </dl>
            <div className="mt-4 flex flex-wrap gap-1.5">
              <CopyButton text={caseText(f, dossier)} label="Kopieer dit geval met classificatie en bron" done="Gekopieerd met classificatie en bron">
                Kopieer
              </CopyButton>
              <button
                type="button"
                onClick={() => void deliverFile(new Blob([caseMarkdown(f, dossier)], { type: "text/markdown;charset=utf-8" }), `${f.id.toLowerCase()}.md`)}
                className={`${pill} cursor-pointer`}
              >
                <Download className="size-3.5" aria-hidden="true" />
                Download
              </button>
              <a href={`${pdfUrl}#page=${f.pdf_page}`} target="_blank" rel="noopener noreferrer" className={pill}>
                <ExternalLink className="size-3.5" aria-hidden="true" />
                Dossier, p. {f.pdf_page}
                <span className="sr-only"> (opent in een nieuw venster)</span>
              </a>
              {recheck && (
                <button type="button" aria-expanded={confirm} onClick={() => setConfirm(!confirm)} className={`${pill} cursor-pointer`}>
                  <Search className="size-3.5" aria-hidden="true" />
                  Nu opnieuw controleren
                </button>
              )}
            </div>
            {recheck && confirm && (
              <div className="mt-3 animate-in rounded-2xl border border-brand/40 bg-background p-4 text-sm leading-relaxed fade-in duration-300">
                <p className="font-semibold">Dit wordt opnieuw gecontroleerd</p>
                <p className="mt-1 font-mono text-[13px] break-words">{recheck.query}</p>
                {(recheck.issues.length > 0 || recheck.skipped > 0) && (
                  <div className="mt-3">
                    <p className="font-semibold">Dit kan niet opnieuw worden bekeken</p>
                    <ul className="mt-1 list-disc space-y-1 pl-5">
                      {recheck.issues.length > 0 && (
                        <li>
                          De {recheck.issues.length === 1 ? "GitHub-melding" : `${recheck.issues.length} GitHub-meldingen`} uit dit dossier {recheck.issues.length === 1 ? "wordt" : "worden"} niet gericht opgevraagd. De controle zoekt zelf naar
                          openbare GitHub-meldingen die dit nummer noemen; dat kunnen andere zijn.
                        </li>
                      )}
                      {recheck.skipped > 0 && <li>{recheck.skipped} andere bronnen uit dit dossier, zoals dashboards en logboeken, vallen buiten de controle.</li>}
                    </ul>
                  </div>
                )}
                <div className="mt-3 flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={search.busy !== null}
                    onClick={() => search.start(recheck.query)}
                    className="press inline-flex h-10 cursor-pointer items-center rounded-full bg-primary px-4 text-sm font-medium text-primary-foreground hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-60"
                  >
                    {recheck.issues.length > 0 || recheck.skipped > 0 ? "Start beperkte controle" : "Start controle"}
                  </button>
                  <Link to="/" search={{ q: recheck.query }} className={pill + " h-10"}>
                    Eerst aanpassen
                  </Link>
                  <button type="button" onClick={() => setConfirm(false)} className="press h-10 cursor-pointer rounded-full px-3 text-sm font-medium underline underline-offset-4">
                    Annuleer
                  </button>
                </div>
                {search.problem && (
                  <p role="alert" className="mt-3">
                    {search.problem}
                  </p>
                )}
              </div>
            )}
            <details className="group mt-4 text-sm">
              <summary className="inline-flex h-9 cursor-pointer list-none items-center gap-1.5 font-medium [&::-webkit-details-marker]:hidden">
                <ChevronDown className="size-4 transition-transform group-open:rotate-180" aria-hidden="true" />
                {f.sources.length} bronnen
              </summary>
              <ul className="mt-2 space-y-2 pl-6">
                {f.sources.map((s) => (
                  <li key={s.id} className="leading-relaxed">
                    <span className="font-mono text-xs text-muted-foreground">{s.id}</span>{" "}
                    {s.url ? (
                      <a href={s.url} target="_blank" rel="noopener noreferrer" lang="en" className="underline underline-offset-2">
                        {s.title}
                      </a>
                    ) : (
                      <span lang="en">{s.title}</span>
                    )}
                    {s.links > 1 && <span className="text-muted-foreground"> (+{s.links - 1} meer)</span>}
                    {s.recheck && <span className="text-muted-foreground"> · opnieuw nagekeken: {s.recheck}</span>}
                  </li>
                ))}
              </ul>
            </details>
          </div>
        )}
      </article>
    </li>
  );
}

function HistoryPage() {
  // The archive is read and checked in the browser, so it loads after the page itself.
  const { data: reply } = useQuery(historyQuery);
  const search = Route.useSearch();
  const navigate = Route.useNavigate();
  const active = [search.bron, search.type, search.status].filter(Boolean).length;
  const [filtersOpen, setFiltersOpen] = useState(active > 0);

  if (!reply) {
    return (
      <div className="mx-auto max-w-3xl pt-8 sm:pt-14" role="status">
        <h1 className="font-serif text-3xl font-semibold">Eerder onderzoek</h1>
        <p className="mt-3 text-muted-foreground">Het archief wordt geladen en nagekeken. De eerste keer duurt dat even.</p>
        <div className="skeleton mt-5 h-28 rounded-2xl" />
        <div className="skeleton mt-3 h-28 rounded-2xl" />
      </div>
    );
  }
  if (!reply.ok) {
    return (
      <div className="mx-auto max-w-3xl pt-8 sm:pt-14">
        <h1 className="font-serif text-3xl font-semibold">Eerder onderzoek</h1>
        <div className="mt-5">
          <Notice title="Nu niet beschikbaar">
            Het archief kon niet worden geladen. Controleer je internetverbinding en probeer het opnieuw.
          </Notice>
        </div>
      </div>
    );
  }
  const dossier = reply.data;
  const parties: [string, string][] = [...new Set(dossier.findings.flatMap((f) => f.parties.map((p) => p.name)))].toSorted().map((p) => [p, p]);
  const types = [...new Map(dossier.findings.map((f) => [f.loss_type, f.loss_type_label])).entries()];
  const statuses = [...new Map(dossier.findings.map((f) => [f.evidence_status, f.evidence_status_label])).entries()];
  const needle = (search.id ?? "").trim().toLowerCase();
  const code = (search.geval ?? "").trim().toUpperCase();
  const known = code !== "" && dossier.findings.some((f) => f.id === code);
  const shown = dossier.findings.filter(
    (f) =>
      (!search.bron || f.parties.some((p) => p.name === search.bron)) &&
      (!search.type || f.loss_type === search.type) &&
      (!search.status || f.evidence_status === search.status) &&
      (!needle ||
        f.id.toLowerCase().includes(needle) ||
        f.title.toLowerCase().includes(needle) ||
        f.sources.some((s) => s.title.toLowerCase().includes(needle))),
  );
  const set = (key: "bron" | "type" | "status" | "id", value: string) =>
    void navigate({ to: ".", search: (prev) => ({ ...prev, [key]: value || undefined }), replace: true, resetScroll: false });

  return (
    <div className="mx-auto max-w-3xl pt-8 sm:pt-14">
      <p className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">Archief · niet opnieuw nagekeken</p>
      <h1 className="mt-2 font-serif text-3xl font-semibold tracking-tight sm:text-4xl">Eerder onderzoek</h1>
      <p className="mt-3 leading-relaxed">
        {dossier.findings.length} gevallen uit eerder onderzoek (dossier {dossier.dossier_version}, {dossier.edition_date}). Bij elk geval staat of het eerder is vastgesteld, een
        vermoeden is of alleen is vergeleken. De teksten zijn in het Engels.
      </p>
      <div className="mt-4 flex flex-wrap items-center gap-1.5">
        {[
          ["Dossier (PDF)", dossier.pdf_url],
          ["Bewijs (JSON)", dossier.json_url],
          ["Manifest", dossier.manifest_url],
        ].map(([text, url]) => (
          <a key={text} href={url} target="_blank" rel="noopener noreferrer" className={pill}>
            <ExternalLink className="size-3.5" aria-hidden="true" />
            {text}
            <span className="sr-only"> (opent in een nieuw venster)</span>
          </a>
        ))}
      </div>
      <p className="mt-2 text-xs text-muted-foreground">De echtheid van deze bestanden is bij het openen gecontroleerd.</p>

      <div className="sticky top-0 z-30 -mx-5 mt-6 bg-background/90 px-5 py-2 backdrop-blur-md">
        <div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-2">
          <ExpandSearch value={search.id ?? ""} onChange={(value) => set("id", value)} label="Zoek in eerder onderzoek" placeholder="Zoek op nummer of woord" />
          <button
            type="button"
            aria-expanded={filtersOpen}
            aria-controls="filters"
            onClick={() => setFiltersOpen(!filtersOpen)}
            className={`press inline-flex h-11 cursor-pointer items-center gap-2 rounded-full border px-4 text-sm font-medium ${active > 0 ? "border-primary bg-primary text-primary-foreground" : "border-input bg-card hover:bg-accent"}`}
          >
            <SlidersHorizontal className="size-4" aria-hidden="true" />
            Filters{active > 0 && ` (${active})`}
          </button>
        </div>
      </div>
      {filtersOpen && (
        <div id="filters" className="mt-2 grid animate-in grid-cols-1 gap-3 rounded-3xl border bg-card p-4 fade-in duration-300 sm:grid-cols-3">
          <Filter label="Organisatie" value={search.bron} options={parties} onChange={(value) => set("bron", value)} />
          <Filter label="Soort" value={search.type} options={types} onChange={(value) => set("type", value)} />
          <Filter label="Hoe zeker" value={search.status} options={statuses} onChange={(value) => set("status", value)} />
          {active > 0 && (
            <button
              type="button"
              onClick={() => void navigate({ to: ".", search: (prev) => ({ id: prev.id }), replace: true, resetScroll: false })}
              className="press h-9 cursor-pointer justify-self-start rounded-full px-3 text-[13px] font-medium underline underline-offset-4"
            >
              Wis filters
            </button>
          )}
        </div>
      )}
      {code !== "" && !known && (
        <div className="mt-4">
          <Notice title={`Geen dossiergeval gevonden met de code ${code}`}>
            Er is geen zoekopdracht gestart. Hieronder staan de gevallen die wel in het dossier zitten.
          </Notice>
        </div>
      )}
      <p className="mt-4 text-sm text-muted-foreground" role="status">
        {shown.length} van {dossier.findings.length} getoond
      </p>

      <ul className="mt-3 grid gap-2">
        {shown.map((f) => (
          <HistoryCard key={`${f.id}-${String(f.id === code)}`} f={f} dossier={dossier} chosen={f.id === code} />
        ))}
      </ul>
      {shown.length === 0 && (
        <div className="mt-2 rounded-2xl border border-dashed p-8 text-center">
          <p className="font-serif text-xl font-semibold">Niets gevonden</p>
          <p className="mt-1 text-sm text-muted-foreground">Niets past bij je zoekwoord en filters.</p>
          <button
            type="button"
            onClick={() => void navigate({ to: ".", search: {}, replace: true, resetScroll: false })}
            className="press mt-4 h-11 cursor-pointer rounded-full border border-input bg-card px-5 text-sm font-medium hover:bg-accent"
          >
            Toon alles
          </button>
        </div>
      )}
    </div>
  );
}
