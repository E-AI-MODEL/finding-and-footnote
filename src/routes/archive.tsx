import { DisclosureSummary } from "@/components/sil/Disclosure";
import { ExportPage } from "@/components/sil/AuditDetails";
import { PageHero } from "@/components/sil/PageHero";
import { queryOptions, useQuery } from "@tanstack/react-query";
import { createFileRoute, Link, type ErrorComponentProps } from "@tanstack/react-router";
import { z } from "zod";

import { ChevronDown, Download, ExternalLink, Search } from "lucide-react";
import { useEffect, useRef, useState } from "react";

import { CopyButton, ExpandSearch, Notice } from "@/components/sil/controls";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useStartSearch } from "@/components/sil/Leads";
import { deliverFile } from "@/lib/sil.actions";
import { getHistory } from "@/lib/sil.engine";
import { caseMarkdown, caseRecheck, caseText, CATEGORY } from "@/lib/sil.history";
import type { History, HistoryFinding } from "@/lib/sil.schema";

const historyQuery = queryOptions({ queryKey: ["history"], queryFn: () => getHistory(), staleTime: 600_000 });

export const Route = createFileRoute("/archive")({
  validateSearch: z.object({
    party: z.string().optional(),
    type: z.string().optional(),
    status: z.string().optional(),
    id: z.string().optional(),
    case: z.string().optional(),
  }),
  head: () => ({
    meta: [
      { title: "Dossier archive | SIL Explorer" },
      { name: "description", content: "Cases, comparisons and trace evidence from the Project SIL research dossier." },
      { property: "og:title", content: "Dossier archive | SIL Explorer" },
      { property: "og:description", content: "Cases, comparisons and trace evidence from the Project SIL research dossier." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  errorComponent: HistoryError,
  notFoundComponent: () => <p className="pt-16">Not found.</p>,
  component: HistoryPage,
});

function HistoryError({ error }: ErrorComponentProps) {
  console.error(error);
  return (
    <div className="pt-8">
      <Notice title="Not loaded">The archive could not be loaded. Try again later.</Notice>
    </div>
  );
}

const pill = "press inline-flex h-9 items-center gap-1.5 rounded-lg border border-input bg-card px-3.5 text-[13px] font-medium hover:bg-accent";
const ALL = "all";

function Filter({ label, value, options, onChange }: { label: string; value: string | undefined; options: [string, string][]; onChange: (value: string) => void }) {
  return (
    <div>
      <p className="mb-1 text-xs font-medium text-muted-foreground">{label}</p>
      <Select value={value ?? ALL} onValueChange={(next) => onChange(next === ALL ? "" : next)}>
        <SelectTrigger aria-label={label} className="h-11 rounded-lg bg-card px-4 shadow-none">
          <SelectValue />
        </SelectTrigger>
        <SelectContent className="rounded-2xl">
          <SelectItem value={ALL}>All</SelectItem>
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
    <li ref={card} className="scroll-mt-40">
      <article aria-labelledby={`${f.id}-titel`} className="border-t bg-background">
        <h2 id={`${f.id}-titel`}>
          <button
            type="button"
            aria-expanded={open}
            onClick={() => setOpen(!open)}
            className="grid w-full cursor-pointer grid-cols-[minmax(0,1fr)_auto] items-start gap-3 py-4 text-left hover:bg-secondary"
          >
            <span className="min-w-0">
              <span className="block text-xs font-semibold tracking-wide text-muted-foreground uppercase">
                <span className="font-mono">{f.id}</span> · {CATEGORY[f.category]}
              </span>
              <span className="mt-1.5 block text-lg leading-snug font-semibold">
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
          <div className="animate-in pb-5 fade-in duration-300">
            <p className="max-w-3xl leading-relaxed">
              {f.finding}
            </p>
            <dl className="mt-4 grid grid-cols-1 gap-2 text-sm sm:grid-cols-3">
              <div className="border-t py-2.5">
                <dt className="text-xs text-muted-foreground">Evidence status</dt>
                <dd className="mt-0.5">
                  {f.evidence_status_label}
                </dd>
              </div>
              <div className="border-t py-2.5">
                <dt className="text-xs text-muted-foreground">Parties</dt>
                <dd className="mt-0.5">
                  {f.parties.map((p) => `${p.name} (${p.role})`).join(", ")}
                </dd>
              </div>
              <div className="border-t py-2.5">
                <dt className="text-xs text-muted-foreground">Hand-over</dt>
                <dd className="mt-0.5">
                  {f.handoff}
                </dd>
              </div>
            </dl>
            <div className="mt-4 flex flex-wrap gap-1.5">
              <CopyButton text={caseText(f, dossier)} label="Copy this case with its classification and source" done="Copied with classification and source">
                Copy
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
                <span className="sr-only"> (opens in a new window)</span>
              </a>
              {recheck && (
                <button type="button" aria-expanded={confirm} onClick={() => setConfirm(!confirm)} className={`${pill} cursor-pointer`}>
                  <Search className="size-3.5" aria-hidden="true" />
                  Re-check now
                </button>
              )}
            </div>
            {recheck && confirm && (
              <div className="mt-3 animate-in rounded-2xl border border-brand/40 bg-background p-4 text-sm leading-relaxed fade-in duration-300">
                <p className="font-semibold">This will be checked again</p>
                <p className="mt-1 font-mono text-[13px] break-words">{recheck.query}</p>
                {(recheck.issues.length > 0 || recheck.skipped > 0) && (
                  <div className="mt-3">
                    <p className="font-semibold">This cannot be checked again</p>
                    <ul className="mt-1 list-disc space-y-1 pl-5">
                      {recheck.issues.length > 0 && (
                        <li>
                          The {recheck.issues.length === 1 ? "GitHub issue" : `${recheck.issues.length} GitHub issues`} of this case {recheck.issues.length === 1 ? "is" : "are"} not requested directly. The check searches public GitHub
                          issues that name this ID; those may be different ones.
                        </li>
                      )}
                      {recheck.skipped > 0 && <li>{recheck.skipped} other {recheck.skipped === 1 ? "source" : "sources"} of this case, such as dashboards and logs, are outside the check.</li>}
                    </ul>
                  </div>
                )}
                <div className="mt-3 flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={search.busy !== null}
                    onClick={() => search.start(recheck.query)}
                    className="press inline-flex h-10 cursor-pointer items-center rounded-lg bg-primary px-4 text-sm font-medium text-primary-foreground hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-60"
                  >
                    {recheck.issues.length > 0 || recheck.skipped > 0 ? "Start limited check" : "Start check"}
                  </button>
                  <Link to="/trace" search={{ q: recheck.query }} className={pill + " h-10"}>
                    Edit first
                  </Link>
                  <button type="button" onClick={() => setConfirm(false)} className="press h-10 cursor-pointer rounded-lg px-3 text-sm font-medium underline underline-offset-4">
                    Cancel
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
              <DisclosureSummary>{f.sources.length} sources</DisclosureSummary>
              <ul className="mt-2 space-y-2 pl-6">
                {f.sources.map((s) => (
                  <li key={s.id} className="leading-relaxed">
                    <span className="font-mono text-xs text-muted-foreground">{s.id}</span>{" "}
                    {s.url ? (
                      <a href={s.url} target="_blank" rel="noopener noreferrer" className="underline underline-offset-2">
                        {s.title}
                      </a>
                    ) : (
                      <span>{s.title}</span>
                    )}
                    {s.links > 1 && <span className="text-muted-foreground"> (+{s.links - 1} more)</span>}
                    {s.recheck && <span className="text-muted-foreground"> · re-check: {s.recheck}</span>}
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
  const active = [search.party, search.type, search.status].filter(Boolean).length;
  const [filtersOpen, setFiltersOpen] = useState(active > 0);

  if (!reply) {
    return (
      <div role="status">
        <PageHero title="Dossier archive"><p>Real cases from our research: what we found, what backs it up, and what we can’t say. Opening one doesn’t start a new check. <Link to="/results" className="font-medium text-foreground underline underline-offset-4">Back to your results</Link></p></PageHero>
        <div className="page-panels"><div className="panel !overflow-visible"><div className="panel-body">
        <p className="mt-3 text-muted-foreground">Loading and verifying the archive. The first time takes a moment.</p>
        <div className="skeleton mt-5 h-28 rounded-2xl" />
        <div className="skeleton mt-3 h-28 rounded-2xl" />
        </div></div></div>
      </div>
    );
  }
  if (!reply.ok) {
    return (
      <div>
        <PageHero title="Dossier archive"><p>Real cases from our research: what we found, what backs it up, and what we can’t say. Opening one doesn’t start a new check. <Link to="/results" className="font-medium text-foreground underline underline-offset-4">Back to your results</Link></p></PageHero>
        <div className="page-panels"><div className="panel !overflow-visible"><div className="panel-body">
        <div className="mt-5">
          <Notice title="Not available right now">
            The archive could not be loaded. Check your internet connection and try again.
          </Notice>
        </div>
        </div></div></div>
      </div>
    );
  }
  const dossier = reply.data;
  const parties: [string, string][] = [...new Set(dossier.findings.flatMap((f) => f.parties.map((p) => p.name)))].toSorted().map((p) => [p, p]);
  const types = [...new Map(dossier.findings.map((f) => [f.loss_type, f.loss_type_label])).entries()];
  const statuses = [...new Map(dossier.findings.map((f) => [f.evidence_status, f.evidence_status_label])).entries()];
  const needle = (search.id ?? "").trim().toLowerCase();
  const code = (search.case ?? "").trim().toUpperCase();
  const known = code !== "" && dossier.findings.some((f) => f.id === code);
  const shown = dossier.findings.filter(
    (f) =>
      (!search.party || f.parties.some((p) => p.name === search.party)) &&
      (!search.type || f.loss_type === search.type) &&
      (!search.status || f.evidence_status === search.status) &&
      (!needle ||
        f.id.toLowerCase().includes(needle) ||
        f.title.toLowerCase().includes(needle) ||
        f.sources.some((s) => s.title.toLowerCase().includes(needle))),
  );
  const set = (key: "party" | "type" | "status" | "id", value: string) =>
    void navigate({ to: ".", search: (prev) => ({ ...prev, [key]: value || undefined }), replace: true, resetScroll: false });

  return (
    <div>
      <PageHero title="Dossier archive"><p>Real cases from our research: what we found, what backs it up, and what we can’t say. Opening one doesn’t start a new check. <Link to="/results" className="font-medium text-foreground underline underline-offset-4">Back to your results</Link></p></PageHero>
      <div className="page-panels"><div className="panel !overflow-visible"><div className="panel-body">
      <p className="mt-3 leading-relaxed">
        {dossier.findings.length} cases in dossier {dossier.dossier_version} ({dossier.edition_date}). Each case separates what the records show from what remains unconfirmed.
      </p>
      <div className="mt-4 flex flex-wrap items-center gap-1.5">
        {[
          ["Dossier (PDF)", dossier.pdf_url],
          ["Evidence (JSON)", dossier.json_url],
          ["Manifest", dossier.manifest_url],
        ].map(([text, url]) => (
          <a key={text} href={url} target="_blank" rel="noopener noreferrer" className={pill}>
            <ExternalLink className="size-3.5" aria-hidden="true" />
            {text}
            <span className="sr-only"> (opens in a new window)</span>
          </a>
        ))}
      </div>
      <p className="mt-2 text-xs text-muted-foreground">These files were verified against their release manifest when the archive opened.</p>

      <div className="mt-6 border-y bg-background py-2">
        <div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-2">
          <ExpandSearch value={search.id ?? ""} onChange={(value) => set("id", value)} label="Search the archive" placeholder="Search by ID or word" />
          <button
            type="button"
            aria-expanded={filtersOpen}
            aria-controls="filters"
            onClick={() => setFiltersOpen(!filtersOpen)}
            className={`press inline-flex h-11 cursor-pointer items-center gap-2 rounded-lg border px-4 text-sm font-medium ${active > 0 ? "border-primary bg-primary text-primary-foreground" : "border-input bg-card hover:bg-accent"}`}
          >
            Filters{active > 0 && ` (${active})`}
          </button>
        </div>
      </div>
      {filtersOpen && (
        <div id="filters" className="mt-2 grid animate-in grid-cols-1 gap-3 border-b bg-background pb-4 fade-in duration-300 sm:grid-cols-3">
          <Filter label="Party" value={search.party} options={parties} onChange={(value) => set("party", value)} />
          <Filter label="Loss type" value={search.type} options={types} onChange={(value) => set("type", value)} />
          <Filter label="Evidence status" value={search.status} options={statuses} onChange={(value) => set("status", value)} />
          {active > 0 && (
            <button
              type="button"
              onClick={() => void navigate({ to: ".", search: (prev) => ({ id: prev.id }), replace: true, resetScroll: false })}
              className="press h-9 cursor-pointer justify-self-start rounded-lg px-3 text-[13px] font-medium underline underline-offset-4"
            >
              Clear filters
            </button>
          )}
        </div>
      )}
      {code !== "" && !known && (
        <div className="mt-4">
          <Notice title={`No dossier case with the code ${code}`}>
            No check was started. The cases that are in the dossier are listed below.
          </Notice>
        </div>
      )}
      <p className="mt-4 text-sm text-muted-foreground" role="status">
        {shown.length} of {dossier.findings.length} shown
      </p>

      <ul className="mt-3 grid">
        {shown.map((f) => (
          <HistoryCard key={`${f.id}-${String(f.id === code)}`} f={f} dossier={dossier} chosen={f.id === code} />
        ))}
      </ul>
      {shown.length === 0 && (
        <div className="mt-2 rounded-2xl border border-dashed p-8 text-center">
          <p className="text-lg font-semibold">Nothing found</p>
          <p className="mt-1 text-sm text-muted-foreground">Nothing matches your search and filters.</p>
          <button
            type="button"
            onClick={() => void navigate({ to: ".", search: {}, replace: true, resetScroll: false })}
            className="press mt-4 h-11 cursor-pointer rounded-lg border border-input bg-card px-5 text-sm font-medium hover:bg-accent"
          >
            Show all
          </button>
        </div>
      )}
      <ExportPage name="archive" data={{ schema: "sil-explorer/page/v1", page: "archive", origin: "historical_dossier", dossier: { ...dossier, findings: shown } }} />
      </div></div></div>
    </div>
  );
}
