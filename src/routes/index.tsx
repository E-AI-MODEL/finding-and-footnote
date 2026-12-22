import { ExportPage } from "@/components/sil/AuditDetails";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { ArrowRight, ChevronDown, Search, X } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { z } from "zod";

import { Magnetic, ProgressRing, TiltList } from "@/components/sil/motion";
import { RunRow } from "@/components/sil/RunList";
import { Suggestions } from "@/components/sil/Suggestions";
import { dossierCode, findIdentifiers } from "@/lib/sil.format";
import { listRuns, previewScope, startRun, warmEngine } from "@/lib/sil.engine";
import { scopeParts } from "@/lib/sil.report";
import { isActive, PROBLEM, runStateText, STEPS } from "@/lib/sil.labels";
import { missingSubjects } from "@/lib/sil.themes";

export const Route = createFileRoute("/")({
  validateSearch: z.object({ q: z.string().optional(), theme: z.string().optional() }),
  head: () => ({
    meta: [
      { title: "SIL Explorer: track Security Information Loss" },
      {
        name: "description",
        content:
          "Compare CVE Program, NVD, GitHub Advisory, OSV.dev and CISA KEV: find stale due dates, conflicting versions and changed severity, with evidence for every value.",
      },
      { property: "og:title", content: "SIL Explorer: track Security Information Loss" },
      {
        property: "og:description",
        content: "Find changes and discrepancies between public vulnerability sources, with the exact source for every value.",
      },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: Home,
});

const MAX = 600;

/** Ready-made checks under the search bar. */
const QUICK = [
  { label: "Log4j", query: "CVE-2021-44228" },
  { label: "axios", query: "GHSA-fvcv-3m26-pcqx" },
  { label: "Ransomware", query: "ransomware" },
];

function Home() {
  const { q, theme } = Route.useSearch();
  const [question, setQuestion] = useState((q ?? "").slice(0, MAX));
  const field = useRef<HTMLInputElement>(null);
  const navigate = useNavigate();
  const client = useQueryClient();
  // Load the research engine while the visitor is still typing.
  useEffect(() => warmEngine(), []);
  const run = useMutation({
    mutationFn: (text: string) => startRun({ data: { question: text } }),
    onSuccess: async (reply) => {
      if (!reply.ok) return;
      // The list must know about the new search, so the button can show its progress.
      void client.invalidateQueries({ queryKey: ["runs"] });
      await navigate({ to: "/result/$id", params: { id: reply.data.id } });
    },
  });
  const recent = useQuery({ queryKey: ["runs"], queryFn: () => listRuns(),
    staleTime: 5000,
    refetchInterval: (query) => {
      const reply = query.state.data;
      return reply?.ok && reply.data.runs.some(isActive) ? 2000 : false;
    },
  });
  // What the search will look at, as the engine itself understands the text, shown before it starts.
  const [settledText, setSettledText] = useState("");
  useEffect(() => {
    const timer = window.setTimeout(() => setSettledText(question.trim()), 500);
    return () => window.clearTimeout(timer);
  }, [question]);
  const understood = useQuery({
    queryKey: ["scope", settledText],
    queryFn: () => previewScope({ data: { question: settledText } }),
    enabled: settledText.length >= 2 && dossierCode(settledText) === null,
    staleTime: Infinity,
  });
  const starting = run.isPending || Boolean(run.data?.ok);
  const problem = run.data && !run.data.ok ? PROBLEM[run.data.problem] : run.isError ? PROBLEM.backend_unavailable : null;
  const trimmed = question.trim();
  const tooShort = trimmed.length < 2;
  const found = findIdentifiers(question);
  const runs = recent.data?.ok ? recent.data.data.runs.slice(0, 3) : [];
  const saved = new Set(recent.data?.ok ? recent.data.data.saved : []);
  const unreachable = recent.data && !recent.data.ok;
  // Only one search runs at a time: while it runs, the search button shows how far it is.
  const busyRun = recent.data?.ok ? recent.data.data.runs.find(isActive) : undefined;
  const lastId = recent.data?.ok ? (recent.data.data.runs.find((item) => item.final_available)?.id ?? null) : null;
  // A typed number can be narrowed to one subject with a tap.
  const narrow = found.used.length > 0 && !starting && !busyRun ? missingSubjects(question) : [];
  const step = busyRun ? Math.max(STEPS.findIndex(([key]) => key === busyRun.phase), 0) : 0;

  const caseCode = dossierCode(trimmed);
  const preview = !caseCode && understood.data && settledText === trimmed ? scopeParts(understood.data) : [];

  function submit(event?: FormEvent) {
    event?.preventDefault();
    // A dossier code opens its historical case. It never starts a live search.
    if (caseCode) return void navigate({ to: "/archive", search: { case: caseCode } });
    if (!tooShort && !starting && !busyRun) run.mutate(trimmed);
  }

  function search(text: string) {
    setQuestion(text);
    if (!starting && !busyRun) run.mutate(text);
  }

  return (
    <div className="mx-auto max-w-2xl pt-8 sm:pt-20">
      <nav className="mb-6 flex gap-2 text-sm"><span className="rounded-full bg-primary px-4 py-2 text-primary-foreground">Investigate</span><Link to="/inquiry" className="rounded-full border px-4 py-2">Inquiry</Link></nav>
      <h1>
        <span className="block font-mono text-5xl font-medium leading-none tracking-tight sm:text-7xl">SIL</span>
        <span className="mt-3 block text-xl font-semibold leading-snug tracking-tight text-balance sm:text-2xl">Security Information Loss</span>
      </h1>
      <p className="mt-3 text-[17px] leading-relaxed text-pretty text-muted-foreground">
        Investigate how security facts and instructions change, diverge or fall behind across public sources. Start with a CVE, GHSA ID, product, package or research question.
      </p>

      <form onSubmit={submit} role="search" className="mt-7" noValidate>
        <div className="glass-surface grid h-14 grid-cols-[auto_minmax(0,1fr)_auto_auto] items-center gap-1 rounded-full border border-input pl-4 pr-1.5 focus-within:border-ring">
          <Search className="size-5 text-muted-foreground" aria-hidden="true" />
          <input
            ref={field}
            id="query"
            name="query"
            type="text"
            inputMode="search"
            value={question}
            maxLength={MAX}
            autoComplete="off"
            autoCapitalize="off"
            autoCorrect="off"
            spellCheck={false}
            enterKeyHint="search"
            aria-label="Search"
            suppressHydrationWarning
            onChange={(event) => setQuestion(event.target.value)}
            placeholder="CVE, GHSA, product or package"
            className="h-full w-full bg-transparent px-2 text-[17px] outline-hidden placeholder:text-muted-foreground"
          />
          {question !== "" && !starting ? (
            <button
              type="button"
              aria-label="Clear"
              onClick={() => {
                setQuestion("");
                field.current?.focus();
              }}
              className="press grid size-10 cursor-pointer place-items-center rounded-full text-muted-foreground hover:bg-accent hover:text-foreground"
            >
              <X className="size-4" aria-hidden="true" />
            </button>
          ) : (
            <span />
          )}
          <Magnetic className="-my-1.5 py-1.5">
            {busyRun ? (
              <Link
                to="/result/$id"
                params={{ id: busyRun.id }}
                aria-label={`In progress, step ${step + 1} of ${STEPS.length}. Open the check`}
                className="press grid size-11 place-items-center rounded-full bg-primary text-primary-foreground hover:bg-primary/90"
              >
                <ProgressRing share={busyRun.state === "queued" ? 0.04 : (step + 0.5) / STEPS.length}>
                  <span className="font-mono text-[13px] font-medium tabular-nums">{step + 1}</span>
                </ProgressRing>
              </Link>
            ) : (
              <button
                type="submit"
                disabled={(tooShort && !caseCode) || starting}
                aria-label={starting ? "Starting" : "Search"}
                className="press grid size-11 cursor-pointer place-items-center rounded-full bg-primary text-primary-foreground hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-45 data-[busy=true]:opacity-100"
                data-busy={starting}
              >
                {starting ? <ProgressRing share={null} /> : <ArrowRight className="size-5" aria-hidden="true" />}
              </button>
            )}
          </Magnetic>
        </div>
        <p className="mt-2 min-h-5 px-4 text-xs text-muted-foreground" aria-live="polite">
          {busyRun
            ? `A check is already running: ${runStateText(busyRun).toLowerCase()} (step ${step + 1} of ${STEPS.length}). Tap the circle to open it.`
            : starting
              ? "Starting…"
              : caseCode
                ? `${caseCode} is a dossier code. It opens that case in the archive; no check is started.`
                : preview.length > 0
                  ? `Query: ${preview.join(" · ")}`
                  : found.used.length > 0
                    ? `Searching ${found.used.join(", ")}`
                    : ""}
          {!starting && !busyRun && found.dropped.length > 0 && ` (three IDs at most per check)`}
        </p>
        {narrow.length > 0 && (
          <ul aria-label="Narrow your query" className="mb-1 flex flex-wrap gap-2">
            {narrow.map((subject) => (
              <li key={subject.query}>
                <button
                  type="button"
                  onClick={() => setQuestion(`${trimmed} ${subject.query}`)}
                  className="press inline-flex h-11 cursor-pointer items-center rounded-full border border-dashed border-input px-4 text-sm hover:bg-accent/50"
                >
                  + {subject.label}
                </button>
              </li>
            ))}
          </ul>
        )}
        <ul aria-label="Examples" className="flex flex-wrap gap-2">
          {QUICK.map((item) => (
            <li key={item.query}>
              <button
                type="button"
                disabled={starting || Boolean(busyRun)}
                onClick={() => search(item.query)}
                className="press glass-surface inline-flex h-11 cursor-pointer items-center rounded-full border px-4 text-sm hover:bg-accent/50 disabled:cursor-not-allowed disabled:opacity-45"
              >
                {item.label}
              </button>
            </li>
          ))}
        </ul>
        <Suggestions themeKey={theme ?? "now"} lastId={lastId} disabled={starting || Boolean(busyRun)} onPick={search} />
        <div aria-live="assertive">
          {problem && (
            <p role="alert" className="mt-3 rounded-2xl border border-brand/40 bg-card p-4 text-sm leading-relaxed">
              {problem}
            </p>
          )}
        </div>
      </form>

      {(runs.length > 0 || unreachable) && (
        <section aria-labelledby="latest" className="mt-8">
          <div className="flex items-baseline justify-between gap-3">
            <h2 id="latest" className="text-sm font-semibold">
              Your latest results
            </h2>
            {runs.length > 0 && (
              <Link to="/results" className="text-sm font-medium underline underline-offset-4">
                View all
              </Link>
            )}
          </div>
          {unreachable ? (
            <p className="mt-3 rounded-2xl border border-brand/40 bg-card p-4 text-sm leading-relaxed">
              Search is unavailable right now. Check your internet connection.
            </p>
          ) : (
            <TiltList className="mt-3 grid animate-in gap-2 fade-in duration-500">
              {runs.map((item) => (
                <RunRow key={item.id} run={item} saved={saved.has(item.id)} />
              ))}
            </TiltList>
          )}
        </section>
      )}
      <details className="group mt-8 border-t pt-2">
        <summary className="press flex h-11 cursor-pointer list-none items-center justify-between gap-3 px-1 [&::-webkit-details-marker]:hidden">
          <h2 className="text-sm font-semibold">Tracked data points</h2>
          <ChevronDown className="size-4 shrink-0 text-muted-foreground transition-transform group-open:rotate-180" aria-hidden="true" />
        </summary>
        <dl className="mt-2 grid gap-x-7 gap-y-4 sm:grid-cols-2">
          {[
            ["Version changes", "What a source changed in its own advisory, with the old and the new value."],
            ["Cross-source discrepancies", "Where two sources state different values for the same vulnerability."],
            ["Affected versions", "The ranges each source lists as affected, and where it is fixed."],
            ["Remediation due dates", "The current CISA KEV due date, and places that still show an old one."],
            ["Severity", "CVSS, EPSS, weakness (CWE) and known ransomware use."],
            ["Status", "Whether an advisory was withdrawn or a record rejected."],
          ].map(([name, text]) => (
            <div key={name}>
              <dt className="text-sm font-medium">{name}</dt>
              <dd className="mt-1 text-sm leading-relaxed text-muted-foreground">{text}</dd>
            </div>
          ))}
        </dl>
        <p className="mt-6 border-t pt-4 text-sm leading-relaxed text-muted-foreground">
          Every value links to its source and its evidence. Save a result, export it as Markdown or JSON, or go further with Deep search.
        </p>
        <p className="mt-3 text-xs leading-relaxed text-muted-foreground">
          Sources: CVE Program, NVD, GitHub Advisory Database, OSV.dev, CISA KEV, FIRST EPSS and public GitHub issues.
        </p>
      </details>
      <ExportPage name="home" data={{ schema: "sil-explorer/page/v1", page: "home", recent_runs: runs }} disabled={!recent.data?.ok} />
    </div>
  );
}
