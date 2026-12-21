import { useMutation, useQuery } from "@tanstack/react-query";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { ArrowRight, ArrowUpLeft, Crosshair, LoaderCircle, X } from "lucide-react";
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
      { title: "SIL Explorer: spoor gemiste wijzigingen op" },
      {
        name: "description",
        content:
          "Zoek gemiste wijzigingen en tegenstrijdige informatie over beveiligingslekken. Bekijk wat verschilt, met de bronnen erbij.",
      },
      { property: "og:title", content: "SIL Explorer: spoor gemiste wijzigingen op" },
      {
        property: "og:description",
        content: "Spoor gemiste wijzigingen en verschillen tussen beveiligingsbronnen op, met de bronnen erbij.",
      },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: Home,
});

const EXAMPLES = [
  { title: "Een wijziging die niet is overgenomen", question: "Kwam een aangepaste deadline ook bij andere bronnen terecht?" },
  { title: "Verschillende kwetsbare versies", question: "Noemen NVD en GitHub dezelfde kwetsbare versies bij CVE-2021-44228?" },
  { title: "Een ander oordeel over de ernst", question: "Is GHSA-jfh8-c2jp-5v3q overal even ernstig?" },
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
      <h1 className="font-mono text-[1.75rem] font-medium leading-[1.25] tracking-tight sm:text-[2.75rem]">Spoor gemiste wijzigingen op</h1>
      <p className="mt-3 text-[17px] leading-relaxed text-muted-foreground">
        Een deadline die niet is overgenomen. Een ander hersteladvies. Bronnen die elkaar tegenspreken.
        Vind wat je met één bron niet ziet, met de bronnen erbij.
      </p>

      <form onSubmit={submit} className="mt-7" noValidate>
        <label htmlFor="vraag" className="mb-2 block text-sm font-medium">Wat wil je uitzoeken?</label>
        <div className="glass-surface rounded-2xl border border-input p-2 focus-within:border-ring">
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
              suppressHydrationWarning
              aria-describedby="vraag-hulp"
              onChange={(event) => setQuestion(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter" && !event.shiftKey) submit(event);
              }}
              placeholder="Bijv. Welke bronnen missen de aangepaste deadline?"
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
                  <span>We zoeken op</span>
                  {found.used.map((id) => (
                    <Chip key={id} className="font-mono text-foreground">
                      {id}
                    </Chip>
                  ))}
                  {found.dropped.length > 0 && <span>Maximaal drie per keer. Niet meegenomen: {found.dropped.join(", ")}.</span>}
                </>
              ) : (
<span>Tip: met een CVE-nummer krijg je een preciezer antwoord.</span>
              )}
            </div>
            <button
              type="submit"
              disabled={tooShort || starting}
              className="press relative inline-flex h-12 w-full shrink-0 cursor-pointer items-center justify-center gap-2 overflow-hidden rounded-xl bg-primary px-6 font-mono text-sm font-medium text-primary-foreground hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-45 data-[busy=true]:opacity-100 sm:w-auto"
              data-busy={starting}
            >
              {starting ? (
                <>
                  <LoaderCircle className="size-4 animate-spin" aria-hidden="true" />
                  Bezig met starten…
                  <span aria-hidden="true" className="absolute inset-x-0 bottom-0 h-1 overflow-hidden bg-primary-foreground/20">
                    <span className="slide-bar block h-full w-1/3 rounded-full bg-primary-foreground" />
                  </span>
                </>
              ) : (
                <>
                  Zoek verschillen
                  <ArrowRight className="size-4" aria-hidden="true" />
                </>
              )}
            </button>
          </div>
        </div>
        <p className="mt-2 px-3 text-xs text-muted-foreground">
          Dit duurt hooguit vijf minuten. {question.length > MAX - 100 && `${question.length} van ${MAX} tekens.`}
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
          Dit kun je uitzoeken
        </h2>
        <ul className="mt-3 grid gap-2">
          {EXAMPLES.map((example) => (
            <li key={example.title}>
              <button
                type="button"
                onClick={() => {
                  setQuestion(example.question);
                  field.current?.focus();
                  window.scrollTo({ top: 0, behavior: "smooth" });
                }}
                className="press grid w-full cursor-pointer grid-cols-[auto_minmax(0,1fr)] items-center gap-3 glass-surface rounded-xl border px-4 py-3 text-left text-[15px] leading-snug hover:bg-accent/50"
              >
                <ArrowUpLeft className="size-4 text-muted-foreground" aria-hidden="true" />
                <span>
                  <span className="block font-medium">{example.title}</span>
                  <span className="mt-1 block text-sm text-muted-foreground">{example.question}</span>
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
              Je laatste resultaten
            </h2>
            {runs.length > 0 && (
              <Link to="/onderzoeken" className="text-sm font-medium underline underline-offset-4">
                Alles bekijken
              </Link>
            )}
          </div>
          {unreachable ? (
            <p className="mt-3 rounded-2xl border border-brand/40 bg-card p-4 text-sm leading-relaxed">
              Controleren kan nu even niet: de dienst die de bronnen ophaalt is niet bereikbaar.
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
