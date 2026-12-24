import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { ArrowRight, X } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { z } from "zod";

import { Disclosure } from "@/components/sil/Disclosure";
import { Magnetic, ProgressRing } from "@/components/sil/motion";
import { PageHero } from "@/components/sil/PageHero";
import { Working } from "@/components/sil/Working";
import { Suggestions } from "@/components/sil/Suggestions";
import { dossierCode, findIdentifiers } from "@/lib/sil.format";
import { listRuns, previewScope, startRun, warmEngine } from "@/lib/sil.engine";
import { scopeParts } from "@/lib/sil.report";
import { isActive, PROBLEM, runStateText } from "@/lib/sil.labels";
import { missingSubjects } from "@/lib/sil.themes";

export const Route = createFileRoute("/trace")({
  validateSearch: z.object({ q: z.string().optional(), theme: z.string().optional(), gap: z.string().max(100).optional() }),
  head: () => ({
    meta: [
      { title: "Signal Trace | SIL Explorer" },
      {
        name: "description",
        content:
          "Compare CVE Program, NVD, GitHub Advisory, OSV.dev and CISA KEV: find stale due dates, conflicting versions and changed severity, with evidence for every value.",
      },
      { property: "og:title", content: "Signal Trace | SIL Explorer" },
      {
        property: "og:description",
        content: "Find changes and discrepancies between public vulnerability sources, with the exact source for every value.",
      },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: SignalTrace,
});

const MAX = 600;

function SignalTrace() {
  const { q, gap } = Route.useSearch();
  const [question, setQuestion] = useState((q ?? "").slice(0, MAX));
  const field = useRef<HTMLInputElement>(null);
  const navigate = useNavigate();
  const client = useQueryClient();
  // Load the research engine while the visitor is still typing.
  useEffect(() => warmEngine(), []);
  const run = useMutation({
    mutationFn: (text: string) => startRun({ data: { question: text, ...(gap && text === q ? { gap } : {}) } }),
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
  // Only one search runs at a time: while it runs, the search button shows how far it is.
  const busyRun = recent.data?.ok ? recent.data.data.runs.find(isActive) : undefined;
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

  // From the first tap on, the page shows one thing: that it is working.
  if (starting) return <Working title="Getting ready" now={`Starting the check of ${trimmed}. The first time takes a little longer, because the research engine loads in your browser.`} />;
  return (
    <div>
      <PageHero title="Signal Trace">
        <p>Got a CVE? See who says what. NVD, CISA, GitHub, Microsoft, and Red Hat, side by side: what matches, what doesn’t, what changed, and what’s still out of date.</p>
      </PageHero>

      <div className="page-panels">
      <section aria-label="Trace a record">
      {gap && trimmed === q && <p className="mb-3 text-sm leading-relaxed text-muted-foreground">The open question from your Discovery goes along with this trace.</p>}
      <form onSubmit={submit} role="search" noValidate>
        <div className="grid h-14 grid-cols-[minmax(0,1fr)_auto_auto] items-center gap-1 overflow-hidden rounded-lg border border-input bg-card pl-2 focus-within:outline-2 focus-within:outline-ring">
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
            aria-label="Product or vulnerability ID"
            suppressHydrationWarning
            onChange={(event) => setQuestion(event.target.value)}
            placeholder="Product name or CVE ID"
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
          <Disclosure label="Refine this search" className="sil-home-disclosure">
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
          </Disclosure>
        )}
        <div aria-live="assertive">
          {problem && (
            <p role="alert" className="mt-3 rounded-2xl border border-brand/40 bg-card p-4 text-sm leading-relaxed">
              {problem}
            </p>
          )}
        </div>
      </form>
      <Suggestions disabled={starting || Boolean(busyRun)} onPick={search} />
      </section>

      <Disclosure label="Sources and fields covered" className="sil-home-disclosure border-t">
        <dl className="grid gap-x-7 gap-y-4 sm:grid-cols-2">
          {[
            ["Version changes", "What a source changed in its own advisory, with the old and the new value."],
            ["Cross-source discrepancies", "Where two sources state different values for the same vulnerability."],
            ["Affected versions", "The versions each source lists as affected or fixed."],
            ["Remediation due dates", "The CISA KEV due date and earlier dates that still appear in the records checked."],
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
          Open the evidence behind a value. You can save the result, export it as Markdown or JSON, or follow a new question in Deep search.
        </p>
        <p className="mt-3 text-xs leading-relaxed text-muted-foreground">
          Sources: CVE Program, NVD, GitHub Advisory Database, OSV.dev, CISA KEV, FIRST EPSS and public GitHub issues.
        </p>
      </Disclosure>
      </div>
    </div>
  );
}
