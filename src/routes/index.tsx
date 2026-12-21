import { useMutation, useQuery } from "@tanstack/react-query";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { ArrowRight, LoaderCircle, Search, X } from "lucide-react";
import { useRef, useState, type FormEvent } from "react";
import { z } from "zod";

import { RunRow } from "@/components/sil/RunList";
import { findIdentifiers } from "@/lib/sil.format";
import { listRuns, startRun } from "@/lib/sil.functions";
import { PROBLEM } from "@/lib/sil.labels";

export const Route = createFileRoute("/")({
  validateSearch: z.object({ q: z.string().optional() }),
  head: () => ({
    meta: [
      { title: "SIL Explorer: vergelijk beveiligingsbronnen" },
      {
        name: "description",
        content:
          "Onderzoek aangepaste meldingen, verschillen tussen beveiligingsbronnen en kwetsbare versies. Bekijk de gevonden gegevens met de bronnen erbij.",
      },
      { property: "og:title", content: "SIL Explorer: vergelijk beveiligingsbronnen" },
      {
        property: "og:description",
        content: "Bekijk wat is aangepast, vergelijk gegevens tussen bronnen en leg kwetsbare versies naast elkaar.",
      },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: Home,
});

const EXAMPLES = ["log4j", "CVE-2023-20867 deadline", "CVE-2021-44228 ernst", "CVE-2021-44228 versies"];
const MAX = 600;

function Home() {
  const { q } = Route.useSearch();
  const [question, setQuestion] = useState((q ?? "").slice(0, MAX));
  const field = useRef<HTMLInputElement>(null);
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
  const tooShort = trimmed.length < 2;
  const found = findIdentifiers(question);
  const runs = recent.data?.ok ? recent.data.data.runs.slice(0, 3) : [];
  const unreachable = recent.data && !recent.data.ok;

  function submit(event?: FormEvent) {
    event?.preventDefault();
    if (!tooShort && !starting) run.mutate(trimmed);
  }

  function search(text: string) {
    setQuestion(text);
    if (!starting) run.mutate(text);
  }

  return (
    <div className="mx-auto max-w-2xl pt-8 sm:pt-20">
      <h1 className="font-mono text-[1.75rem] font-medium leading-[1.25] tracking-tight sm:text-[2.75rem]">Ontdek verschillen tussen beveiligingsbronnen</h1>
      <p className="mt-3 text-[17px] leading-relaxed text-muted-foreground">
        Typ een naam, nummer of losse woorden. Bekijk wat is aangepast en wat bronnen over hetzelfde lek vertellen, met de bronnen erbij.
      </p>

      <form onSubmit={submit} role="search" className="mt-7" noValidate>
        <div className="glass-surface grid h-14 grid-cols-[auto_minmax(0,1fr)_auto_auto] items-center gap-1 rounded-full border border-input pl-4 pr-1.5 focus-within:border-ring">
          <Search className="size-5 text-muted-foreground" aria-hidden="true" />
          <input
            ref={field}
            id="vraag"
            name="vraag"
            type="text"
            inputMode="search"
            value={question}
            maxLength={MAX}
            autoComplete="off"
            autoCapitalize="off"
            autoCorrect="off"
            spellCheck={false}
            enterKeyHint="search"
            aria-label="Zoeken"
            suppressHydrationWarning
            onChange={(event) => setQuestion(event.target.value)}
            placeholder="Naam, nummer of vraag"
            className="h-full w-full bg-transparent px-2 text-[17px] outline-hidden placeholder:text-muted-foreground"
          />
          {question !== "" && !starting ? (
            <button
              type="button"
              aria-label="Leegmaken"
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
          <button
            type="submit"
            disabled={tooShort || starting}
            aria-label={starting ? "Bezig met starten" : "Zoek"}
            className="press grid size-11 cursor-pointer place-items-center rounded-full bg-primary text-primary-foreground hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-45 data-[busy=true]:opacity-100"
            data-busy={starting}
          >
            {starting ? <LoaderCircle className="size-5 animate-spin" aria-hidden="true" /> : <ArrowRight className="size-5" aria-hidden="true" />}
          </button>
        </div>
        <p className="mt-2 min-h-5 px-4 text-xs text-muted-foreground" aria-live="polite">
          {starting ? "Bezig met starten…" : found.used.length > 0 ? `We zoeken op ${found.used.join(", ")}` : ""}
          {!starting && found.dropped.length > 0 && ` (maximaal drie per keer)`}
        </p>
        <ul aria-label="Voorbeelden" className="mt-2 flex flex-wrap gap-2">
          {EXAMPLES.map((example) => (
            <li key={example}>
              <button
                type="button"
                disabled={starting}
                onClick={() => search(example)}
                className="press glass-surface inline-flex h-11 cursor-pointer items-center rounded-full border px-4 font-mono text-sm hover:bg-accent/50 disabled:cursor-not-allowed disabled:opacity-45"
              >
                {example}
              </button>
            </li>
          ))}
        </ul>
        <div aria-live="assertive">
          {problem && (
            <p role="alert" className="mt-3 rounded-2xl border border-brand/40 bg-card p-4 text-sm leading-relaxed">
              {problem}
            </p>
          )}
        </div>
      </form>

      <section aria-labelledby="mogelijkheden" className="mt-8 border-t pt-6">
        <h2 id="mogelijkheden" className="text-sm font-semibold">Wat kun je onderzoeken?</h2>
        <dl className="mt-4 grid gap-5 sm:grid-cols-3">
          <div>
            <dt className="font-mono text-sm font-medium">Wat is aangepast?</dt>
            <dd className="mt-2 text-sm leading-relaxed text-muted-foreground">
              Bekijk oude en nieuwe meldingen: een andere deadline, gewijzigde gegevens of een lek dat van een lijst is gehaald.
            </dd>
          </div>
          <div>
            <dt className="font-mono text-sm font-medium">Waar verschillen bronnen?</dt>
            <dd className="mt-2 text-sm leading-relaxed text-muted-foreground">
              Vergelijk gegevens die een bron van een andere overneemt. Zie wat gelijk is en wat afwijkt.
            </dd>
          </div>
          <div>
            <dt className="font-mono text-sm font-medium">Welke versies noemen ze?</dt>
            <dd className="mt-2 text-sm leading-relaxed text-muted-foreground">
              Leg de kwetsbare versies naast elkaar. De beschrijvingen blijven zichtbaar zoals de bronnen ze geven.
            </dd>
          </div>
        </dl>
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
