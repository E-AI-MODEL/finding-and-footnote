import { queryOptions, useSuspenseQuery } from "@tanstack/react-query";
import { createFileRoute, Link, type ErrorComponentProps } from "@tanstack/react-router";
import { z } from "zod";

import { getHistory } from "@/lib/sil.functions";
import type { HistoryFinding } from "@/lib/sil.schema";

const historyQuery = queryOptions({ queryKey: ["history"], queryFn: () => getHistory(), staleTime: 600_000 });

export const Route = createFileRoute("/eerder-onderzoek")({
  validateSearch: z.object({
    bron: z.string().optional(),
    type: z.string().optional(),
    status: z.string().optional(),
    id: z.string().optional(),
  }),
  loader: ({ context }) => context.queryClient.ensureQueryData(historyQuery),
  head: () => ({
    meta: [
      { title: "Eerder onderzoek | SIL Explorer" },
      { name: "description", content: "Eerder gedocumenteerd onderzoek naar verlies van beveiligingsinformatie, uit dossier 4.1." },
      { property: "og:title", content: "Eerder onderzoek | SIL Explorer" },
      { property: "og:description", content: "Eerder gedocumenteerd onderzoek naar verlies van beveiligingsinformatie, uit dossier 4.1." },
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
    <p role="alert" className="pt-16">
      Het eerdere onderzoek kon niet worden geladen.
    </p>
  );
}

const CATEGORY: Record<HistoryFinding["category"], string> = {
  historical_documented: "Eerder gedocumenteerd onderzoek",
  historical_hypothesis: "Historische hypothese",
  comparison_without_loss_classification: "Vergelijking zonder classificatie als informatieverlies",
};

const selectClass = "mt-1 h-10 w-full rounded-md border border-input bg-card px-2 text-sm";

function HistoryPage() {
  const { data: reply } = useSuspenseQuery(historyQuery);
  const search = Route.useSearch();
  const navigate = Route.useNavigate();

  if (!reply.ok) {
    return (
      <div className="pt-16">
        <h1 className="font-serif text-3xl font-semibold">Eerder onderzoek</h1>
        <p role="alert" className="mt-6 border-l-2 border-accent pl-4">
          Het eerdere onderzoek is nu niet beschikbaar: de onderzoeksdienst die het dossier controleert en aanlevert, is
          niet bereikbaar.
        </p>
      </div>
    );
  }
  const dossier = reply.data;
  const parties = [...new Set(dossier.findings.flatMap((f) => f.parties.map((p) => p.name)))].toSorted();
  const types = [...new Map(dossier.findings.map((f) => [f.loss_type, f.loss_type_label])).entries()];
  const statuses = [...new Map(dossier.findings.map((f) => [f.evidence_status, f.evidence_status_label])).entries()];
  const needle = (search.id ?? "").trim().toLowerCase();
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
    navigate({ to: ".", search: (prev) => ({ ...prev, [key]: value || undefined }), replace: true });

  return (
    <div className="pt-12">
      <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
        Eerder gedocumenteerd onderzoek · geen nieuw onderzoek
      </p>
      <h1 className="mt-3 font-serif text-3xl font-semibold sm:text-4xl">Eerder onderzoek</h1>
      <p className="mt-4 max-w-3xl">
        Dit zijn de {dossier.findings.length} onderzoekssporen uit dossier {dossier.dossier_version} (
        {dossier.edition_date}). Ze laten zien wat de methode eerder heeft vastgelegd. Het zijn geen {dossier.findings.length}{" "}
        bevestigde incidenten en ze begrenzen niet wat een nieuw onderzoek kan vinden. De teksten zijn in het
        oorspronkelijke Engels overgenomen.
      </p>
      <p className="mt-3 max-w-3xl text-sm text-muted-foreground">
        De bestanden zijn bij het laden gecontroleerd tegen hun manifest ({dossier.files_checked} bestanden).{" "}
        <a href={dossier.pdf_url} target="_blank" rel="noopener noreferrer" className="underline underline-offset-2">
          Dossier (PDF)
        </a>
        {" · "}
        <a href={dossier.json_url} target="_blank" rel="noopener noreferrer" className="underline underline-offset-2">
          Bewijs (JSON)
        </a>
        {" · "}
        <a href={dossier.manifest_url} target="_blank" rel="noopener noreferrer" className="underline underline-offset-2">
          Manifest
        </a>
      </p>

      <form className="mt-8 grid grid-cols-1 gap-4 border-y py-5 sm:grid-cols-2 lg:grid-cols-4" onSubmit={(e) => e.preventDefault()}>
        <label className="text-sm font-medium">
          Bron of partij
          <select className={selectClass} value={search.bron ?? ""} onChange={(e) => void set("bron", e.target.value)}>
            <option value="">Alle</option>
            {parties.map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </select>
        </label>
        <label className="text-sm font-medium">
          Soort bevinding
          <select className={selectClass} value={search.type ?? ""} onChange={(e) => void set("type", e.target.value)}>
            <option value="">Alle</option>
            {types.map(([id, label]) => (
              <option key={id} value={id}>
                {label}
              </option>
            ))}
          </select>
        </label>
        <label className="text-sm font-medium">
          Bewijsstatus
          <select className={selectClass} value={search.status ?? ""} onChange={(e) => void set("status", e.target.value)}>
            <option value="">Alle</option>
            {statuses.map(([id, label]) => (
              <option key={id} value={id}>
                {label}
              </option>
            ))}
          </select>
        </label>
        <label className="text-sm font-medium">
          Identifier of trefwoord
          <input
            type="search"
            className={selectClass}
            value={search.id ?? ""}
            onChange={(e) => void set("id", e.target.value)}
            placeholder="SIL-001 of CVE-…"
          />
        </label>
      </form>
      <p className="mt-3 text-sm text-muted-foreground" role="status">
        {shown.length} van {dossier.findings.length} getoond
      </p>

      <ul className="mt-2">
        {shown.map((f) => (
          <li key={f.id} className="border-b py-8">
            <article aria-labelledby={`${f.id}-titel`}>
              <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                <span className="font-mono">{f.id}</span> · {f.kind_label} · {CATEGORY[f.category]}
              </p>
              <h2 id={`${f.id}-titel`} lang="en" className="mt-2 font-serif text-2xl font-semibold">
                {f.title}
              </h2>
              <p lang="en" className="mt-3 max-w-3xl">
                {f.finding}
              </p>
              <dl className="mt-4 grid grid-cols-1 gap-x-10 gap-y-3 text-sm sm:grid-cols-2">
                <div>
                  <dt className="text-muted-foreground">Soort bevinding</dt>
                  <dd>{f.loss_type_label}</dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Bewijsstatus (oorspronkelijk)</dt>
                  <dd lang="en">{f.evidence_status_label}</dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Partijen</dt>
                  <dd lang="en">{f.parties.map((p) => `${p.name} (${p.role})`).join(", ")}</dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">Overdracht</dt>
                  <dd lang="en">{f.handoff}</dd>
                </div>
              </dl>
              <div className="mt-4 border-l-2 border-accent pl-4 text-sm">
                <p className="font-medium">Niet vastgesteld</p>
                <p lang="en" className="mt-1">
                  {f.limit}
                </p>
              </div>
              <details className="mt-4 text-sm">
                <summary className="cursor-pointer underline underline-offset-2">
                  Bekijk de {f.sources.length} bronverwijzingen (dossier p. {f.pdf_page})
                </summary>
                <ul className="mt-3 space-y-1.5">
                  {f.sources.map((s) => (
                    <li key={s.id}>
                      <span className="font-mono text-xs text-muted-foreground">{s.id}</span>{" "}
                      {s.url ? (
                        <a href={s.url} target="_blank" rel="noopener noreferrer" lang="en" className="underline underline-offset-2">
                          {s.title}
                        </a>
                      ) : (
                        <span lang="en">{s.title}</span>
                      )}
                      {s.links > 1 && <span className="text-muted-foreground"> (+{s.links - 1} verwijzingen in het register)</span>}
                      {s.recheck && <span className="text-muted-foreground"> · hercontrole: {s.recheck}</span>}
                    </li>
                  ))}
                </ul>
              </details>
            </article>
          </li>
        ))}
      </ul>
      {shown.length === 0 && <p className="py-8">Geen eerder onderzoek dat aan deze filters voldoet.</p>}
      <p className="mt-10">
        <Link to="/" className="underline underline-offset-4">
          Stel een nieuwe vraag
        </Link>
      </p>
    </div>
  );
}
