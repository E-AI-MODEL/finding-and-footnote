import { useMutation, useQuery } from "@tanstack/react-query";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { ArrowRight, ArrowUpLeft, Crosshair, LoaderCircle, Telescope, X } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { z } from "zod";

import { Chip } from "@/components/sil/controls";
import { RunRow } from "@/components/sil/RunList";
import { findIdentifiers } from "@/lib/sil.format";
import { listRuns, startRun } from "@/lib/sil.functions";
import { PROBLEM } from "@/lib/sil.labels";

export const Route = createFileRoute("/")({
  validateSearch: z.object({ q: z.string().optional() }),
  head: () => ({
    meta: [
      { title: "SIL Explorer: is de wijziging ook daar aangekomen?" },
      {
        name: "description",
        content:
          "Stel een vraag over gepubliceerde beveiligingsinformatie. SIL Explorer zoekt de openbare records op, vergelijkt ze en toont wat is vastgesteld.",
      },
      { property: "og:title", content: "SIL Explorer: is de wijziging ook daar aangekomen?" },
      {
        property: "og:description",
        content: "Onderzoek of gewijzigde beveiligingsinformatie ook in andere publicaties is aangekomen.",
      },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: Home,
});

const EXAMPLES = [
  "Beschrijven NVD en GitHub dezelfde getroffen versies van CVE-2021-44228?",
  "Is de ernst van GHSA-jfh8-c2jp-5v3q overal gelijk?",
  "Kwam de aangepaste deadline ook in andere publicaties terecht?",
];
const MAX = 600;

function Home() {
  const { q } = Route.useSearch();
  const [question, setQuestion] = useState((q ?? "").slice(0, MAX));
  const field = useRef<HTMLTextAreaElement>(null);
  const navigate = useNavigate();
  const start = useServerFn(startRun);
  const list = useServerFn(listRuns);
  const run = useMutation({
    mutationFn: (text: string) => start({ data: { question: text } }),
    onSuccess: async (reply) => {
      if (reply.ok) await navigate({ to: "/onderzoek/$id", params: { id: reply.data.id } });
    },
  });
  const recent = useQuery({ queryKey: ["runs"], queryFn: () => list(), staleTime: 5000 });
  const starting = run.isPending || Boolean(run.data?.ok);
  const problem = run.data && !run.data.ok ? PROBLEM[run.data.problem] : run.isError ? PROBLEM.backend_unavailable : null;
  const trimmed = question.trim();
  const tooShort = trimmed.length < 3;
  const found = findIdentifiers(question);
  const runs = recent.data?.ok ? recent.data.data.runs.slice(0, 3) : [];
  const unreachable = recent.data && !recent.data.ok;

  useEffect(() => {
    const el = field.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${el.scrollHeight}px`;
  }, [question]);

  function submit(event?: FormEvent) {
    event?.preventDefault();
    if (!tooShort && !starting) run.mutate(trimmed);
  }

  return (
    <div className="mx-auto max-w-2xl pt-8 sm:pt-20">
      <h1 className="font-serif text-[2rem] font-semibold leading-[1.15] tracking-tight sm:text-5xl">Is de wijziging ook daar aangekomen?</h1>
      <p className="mt-3 text-[17px] leading-relaxed text-muted-foreground">
        Stel een vraag over gepubliceerde beveiligingsinformatie. De openbare bronnen worden nu opgehaald en vergeleken.
      </p>

      <form onSubmit={submit} className="mt-7" noValidate>
        <div className="rounded-3xl border border-input bg-card p-2 shadow-xs focus-within:border-foreground">
          <div className="grid grid-cols-[minmax(0,1fr)_auto] items-start">
            <textarea
              ref={field}
              id="vraag"
              name="vraag"
              rows={2}
              value={question}
              maxLength={MAX}
              autoComplete="off"
              enterKeyHint="search"
              aria-label="Je vraag"
              aria-describedby="vraag-hulp"
              onChange={(event) => setQuestion(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter" && !event.shiftKey) submit(event);
              }}
              placeholder="Bijvoorbeeld: is de deadline van CVE-2021-44228 overal gelijk?"
              className="max-h-60 min-h-16 w-full resize-none bg-transparent px-3 py-2.5 text-[17px] leading-snug outline-hidden placeholder:text-muted-foreground"
            />
            {question !== "" && (
              <button
                type="button"
                aria-label="Vraag leegmaken"
                onClick={() => {
                  setQuestion("");
                  field.current?.focus();
                }}
                className="press grid size-10 cursor-pointer place-items-center rounded-full text-muted-foreground hover:bg-accent hover:text-foreground"
              >
                <X className="size-4" aria-hidden="true" />
              </button>
            )}
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-2 px-1 pb-1">
            <div id="vraag-hulp" className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5 text-xs text-muted-foreground" aria-live="polite">
              {found.used.length > 0 ? (
                <>
                  <Crosshair className="size-3.5 shrink-0" aria-hidden="true" />
                  <span>Gericht op</span>
                  {found.used.map((id) => (
                    <Chip key={id} className="font-mono text-foreground">
                      {id}
                    </Chip>
                  ))}
                  {found.dropped.length > 0 && <span>Hooguit drie tegelijk: {found.dropped.join(", ")} valt af.</span>}
                </>
              ) : (
                <>
                  <Telescope className="size-3.5 shrink-0" aria-hidden="true" />
                  <span>Geen CVE of GHSA genoemd: breed onderzoek. Met een identifier wordt het gerichter.</span>
                </>
              )}
            </div>
            <button
              type="submit"
              disabled={tooShort || starting}
              className="press relative inline-flex h-12 w-full shrink-0 cursor-pointer items-center justify-center gap-2 overflow-hidden rounded-full bg-primary px-6 text-base font-medium text-primary-foreground hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-45 data-[busy=true]:opacity-100 sm:w-auto"
              data-busy={starting}
            >
              {starting ? (
                <>
                  <LoaderCircle className="size-4 animate-spin" aria-hidden="true" />
                  Onderzoek wordt gestart…
                  <span aria-hidden="true" className="absolute inset-x-0 bottom-0 h-1 overflow-hidden bg-primary-foreground/20">
                    <span className="slide-bar block h-full w-1/3 rounded-full bg-primary-foreground" />
                  </span>
                </>
              ) : (
                <>
                  Zoek in bronnen
                  <ArrowRight className="size-4" aria-hidden="true" />
                </>
              )}
            </button>
          </div>
        </div>
        <p className="mt-2 px-3 text-xs text-muted-foreground">
          Een onderzoek duurt hooguit vijf minuten. {question.length > MAX - 100 && `${question.length} van ${MAX} tekens.`}
        </p>
        <div aria-live="assertive">
          {problem && (
            <p role="alert" className="mt-3 rounded-2xl border border-brand/40 bg-card p-4 text-sm leading-relaxed">
              {problem}
            </p>
          )}
        </div>
      </form>

      <section aria-labelledby="voorbeelden" className="mt-10">
        <h2 id="voorbeelden" className="text-sm font-semibold">
          Begin met een voorbeeld
        </h2>
        <ul className="mt-3 grid gap-2">
          {EXAMPLES.map((example) => (
            <li key={example}>
              <button
                type="button"
                onClick={() => {
                  setQuestion(example);
                  field.current?.focus();
                  window.scrollTo({ top: 0, behavior: "smooth" });
                }}
                className="press grid w-full cursor-pointer grid-cols-[auto_minmax(0,1fr)] items-center gap-3 rounded-2xl border bg-card px-4 py-3 text-left text-[15px] leading-snug hover:bg-accent/50"
              >
                <ArrowUpLeft className="size-4 text-muted-foreground" aria-hidden="true" />
                <span>
                  {example}
                  <span className="sr-only"> (zet deze vraag in het veld)</span>
                </span>
              </button>
            </li>
          ))}
        </ul>
      </section>

      {(runs.length > 0 || unreachable) && (
        <section aria-labelledby="laatste" className="mt-10">
          <div className="flex items-baseline justify-between gap-3">
            <h2 id="laatste" className="text-sm font-semibold">
              Laatste onderzoeken
            </h2>
            {runs.length > 0 && (
              <Link to="/onderzoeken" className="text-sm font-medium underline underline-offset-4">
                Alle onderzoeken
              </Link>
            )}
          </div>
          {unreachable ? (
            <p className="mt-3 rounded-2xl border border-brand/40 bg-card p-4 text-sm leading-relaxed">
              De onderzoeksdienst is nu niet bereikbaar. Een nieuwe vraag kan daardoor niet worden onderzocht.
            </p>
          ) : (
            <ul className="mt-3 grid animate-in gap-2 fade-in duration-500">
              {runs.map((item) => (
                <RunRow key={item.id} run={item} />
              ))}
            </ul>
          )}
        </section>
      )}
    </div>
  );
}
