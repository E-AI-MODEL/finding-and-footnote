import { DisclosureSummary } from "@/components/sil/Disclosure";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { ArrowRight, Search, X } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { z } from "zod";

import { Magnetic, ProgressRing, TiltList } from "@/components/sil/motion";
import { NewestCves } from "@/components/sil/NewestCves";
import { SignalLines } from "@/components/sil/SignalLines";
import { RunRow } from "@/components/sil/RunList";
import { Suggestions } from "@/components/sil/Suggestions";
import { dossierCode, findIdentifiers } from "@/lib/sil.format";
import { listRuns, previewScope, startRun, warmEngine } from "@/lib/sil.engine";
import { scopeParts } from "@/lib/sil.report";
import { isActive, PROBLEM, runStateText } from "@/lib/sil.labels";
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

/** The method in four lines. Each one is enforced by the engine or the validator, not only promised here. */
const PRINCIPLES = [
  ["A gap is a result", "What the sources leave open is recorded as a question with a next step. It is never filled in, and nothing found is not proof that nothing is there."],
  ["Every value has a receipt", "Its source, version date and SHA-256 fingerprint. A comparison that does not match its receipt is left out."],
  ["AI may suggest, not decide", "No AI model writes a finding. In Deep search it may only choose which open question to follow next."],
  ["A difference is not yet a loss", "Changed, copied and lost are three separate steps. An arrow appears only when the hand-over is documented, and no result claims to know what a security team saw."],
] as const;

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
  const round = busyRun?.progress.round ?? 0;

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
    <div className="mx-auto max-w-2xl pt-12 sm:pt-20">
      <SignalLines />
      <h1 className="page-title">Signal Trace</h1>
      <p className="mt-4 text-base font-medium">Find Security Information Loss</p>
      <p className="mt-1 text-base leading-relaxed text-pretty text-muted-foreground">
        A due date changes, a version range narrows, a condition disappears, and the copy people rely on does not show it. See what each public source said, when it changed, and what stays unknown.
      </p>

      <form onSubmit={submit} role="search" className="mt-8" noValidate>
        <div className="grid h-14 bg-card grid-cols-[auto_minmax(0,1fr)_auto_auto] items-center gap-1 rounded-lg border border-input pl-4 focus-within:outline-2 focus-within:outline-ring">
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
              className="press grid size-10 cursor-pointer place-items-center rounded-lg text-muted-foreground hover:bg-accent hover:text-foreground"
            >
              <X className="size-4" aria-hidden="true" />
            </button>
          ) : (
            <span />
          )}
          <Magnetic>
            {busyRun ? (
              <Link
                to="/result/$id"
                params={{ id: busyRun.id }}
                aria-label={round > 0 ? `Research round ${round} of up to 3. Open the check` : "Preparing research. Open the check"}
                className="press grid size-[54px] place-items-center rounded-lg bg-primary text-primary-foreground hover:bg-primary/90"
              >
                <ProgressRing share={null}>
                  {round > 0 && <span className="font-mono text-[13px] font-medium tabular-nums">{round}</span>}
                </ProgressRing>
              </Link>
            ) : (
              <button
                type="submit"
                disabled={(tooShort && !caseCode) || starting}
                aria-label={starting ? "Starting" : "Start trace"}
                className="press grid size-[54px] cursor-pointer place-items-center rounded-lg bg-brand text-brand-foreground hover:bg-brand/90 disabled:cursor-not-allowed disabled:opacity-45 data-[busy=true]:opacity-100"
                data-busy={starting}
              >
                {starting ? <ProgressRing share={null} /> : <ArrowRight className="size-5" aria-hidden="true" />}
              </button>
            )}
          </Magnetic>
        </div>
        <p className="mt-2 min-h-5 text-xs text-muted-foreground" aria-live="polite">
          {busyRun
            ? `A check is already running: ${runStateText(busyRun).toLowerCase()}${round > 0 ? ` (round ${round} of up to 3)` : ""}. Tap the circle to open it.`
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
                  className="press inline-flex h-11 cursor-pointer items-center rounded-lg border border-dashed border-input px-4 text-sm hover:bg-accent/50"
                >
                  + {subject.label}
                </button>
              </li>
            ))}
          </ul>
        )}
        <p className="mb-2 text-xs font-medium text-muted-foreground">Try a research query</p>
        <ul aria-label="Examples" className="flex flex-wrap gap-2">
          {QUICK.map((item) => (
            <li key={item.query}>
              <button
                type="button"
                disabled={starting || Boolean(busyRun)}
                onClick={() => search(item.query)}
                className="press inline-flex bg-card h-11 cursor-pointer items-center rounded-lg border px-4 text-sm hover:bg-accent/50 disabled:cursor-not-allowed disabled:opacity-45"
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

      <NewestCves disabled={starting || Boolean(busyRun)} onPick={search} />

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
      <section aria-labelledby="principles" className="mt-10 bg-background">
        <h2 id="principles" className="border-b border-foreground pb-2 text-sm font-medium">How SIL Explorer reaches an answer</h2>
        <dl>
          {PRINCIPLES.map(([name, text]) => (
            <div key={name} className="grid gap-x-6 border-b py-3 sm:grid-cols-[13rem_minmax(0,1fr)]">
              <dt className="text-sm font-medium">{name}</dt>
              <dd className="mt-0.5 text-sm leading-relaxed text-muted-foreground sm:mt-0">{text}</dd>
            </div>
          ))}
        </dl>
      </section>
      <details className="group bg-background pt-2">
        <DisclosureSummary>Tracked data points</DisclosureSummary>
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
    </div>
  );
}
