import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { ArrowRight, Search, X } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { z } from "zod";

import { Magnetic, ProgressRing, TiltList } from "@/components/sil/motion";
import { RunRow } from "@/components/sil/RunList";
import { findIdentifiers } from "@/lib/sil.format";
import { listRuns, startRun, warmEngine } from "@/lib/sil.engine";
import { isActive, PROBLEM, runStateText, STEPS } from "@/lib/sil.labels";

export const Route = createFileRoute("/")({
  validateSearch: z.object({ q: z.string().optional() }),
  head: () => ({
    meta: [
      { title: "SIL Explorer: vind wijzigingen, verschillen en verouderde informatie" },
      {
        name: "description",
        content:
          "Onderzoek actuele en eerdere beveiligingsmeldingen, vergelijk bronnen en vind verouderde deadlines, verschillende versies en gewijzigde ernst.",
      },
      { property: "og:title", content: "SIL Explorer: vind wijzigingen, verschillen en verouderde informatie" },
      {
        property: "og:description",
        content: "Spoor aanpassingen en verschillen op, volg gegevens tussen bronnen en bekijk elk gevonden gegeven met de exacte bron erbij.",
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
  const client = useQueryClient();
  // Load the research engine while the visitor is still typing.
  useEffect(() => warmEngine(), []);
  const run = useMutation({
    mutationFn: (text: string) => startRun({ data: { question: text } }),
    onSuccess: async (reply) => {
      if (!reply.ok) return;
      // The list must know about the new search, so the button can show its progress.
      void client.invalidateQueries({ queryKey: ["runs"] });
      await navigate({ to: "/onderzoek/$id", params: { id: reply.data.id } });
    },
  });
  const recent = useQuery({ queryKey: ["runs"], queryFn: () => listRuns(),
    staleTime: 5000,
    refetchInterval: (query) => {
      const reply = query.state.data;
      return reply?.ok && reply.data.runs.some(isActive) ? 2000 : false;
    },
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
  const step = busyRun ? Math.max(STEPS.findIndex(([key]) => key === busyRun.phase), 0) : 0;

  function submit(event?: FormEvent) {
    event?.preventDefault();
    if (!tooShort && !starting && !busyRun) run.mutate(trimmed);
  }

  function search(text: string) {
    setQuestion(text);
    if (!starting && !busyRun) run.mutate(text);
  }

  return (
    <div className="mx-auto max-w-2xl pt-8 sm:pt-20">
      <h1 className="font-mono text-[1.75rem] font-medium leading-[1.25] tracking-tight sm:text-[2.75rem]">Vind wat er verandert, afwijkt en achterblijft</h1>
      <p className="mt-3 text-[17px] leading-relaxed text-muted-foreground">
        Zoek op een naam, nummer of onderwerp. SIL Explorer bekijkt actuele en eerdere beveiligingsmeldingen, vergelijkt bronnen met elkaar en laat zien waar oude informatie nog voorkomt.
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
          <Magnetic className="-my-1.5 py-1.5">
            {busyRun ? (
              <Link
                to="/onderzoek/$id"
                params={{ id: busyRun.id }}
                aria-label={`Bezig, stap ${step + 1} van ${STEPS.length}. Kijk mee`}
                className="press grid size-11 place-items-center rounded-full bg-primary text-primary-foreground hover:bg-primary/90"
              >
                <ProgressRing share={busyRun.state === "queued" ? 0.04 : (step + 0.5) / STEPS.length}>
                  <span className="font-mono text-[13px] font-medium tabular-nums">{step + 1}</span>
                </ProgressRing>
              </Link>
            ) : (
              <button
                type="submit"
                disabled={tooShort || starting}
                aria-label={starting ? "Bezig met starten" : "Zoek"}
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
            ? `Er loopt al een zoekopdracht: ${runStateText(busyRun).toLowerCase()} (stap ${step + 1} van ${STEPS.length}). Tik op de cirkel om mee te kijken.`
            : starting ? "Bezig met starten…" : found.used.length > 0 ? `We zoeken op ${found.used.join(", ")}` : ""}
          {!starting && !busyRun && found.dropped.length > 0 && ` (maximaal drie per keer)`}
        </p>
        <ul aria-label="Voorbeelden" className="mt-2 flex flex-wrap gap-2">
          {EXAMPLES.map((example) => (
            <li key={example}>
              <button
                type="button"
                disabled={starting || Boolean(busyRun)}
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
        <h2 id="mogelijkheden" className="text-sm font-semibold">Dit kun je allemaal uitzoeken</h2>
        <dl className="mt-5 grid gap-x-7 gap-y-6 sm:grid-cols-2">
          <div>
            <dt className="font-mono text-sm font-medium">Wat is aangepast?</dt>
            <dd className="mt-2 text-sm leading-relaxed text-muted-foreground">
              Vergelijk huidige en eerdere meldingen. Zie wijzigingen in deadlines, hersteladvies, beschrijvingen, verwijzingen, ernst en status — ook als een melding is ingetrokken of van een lijst is gehaald.
            </dd>
          </div>
          <div>
            <dt className="font-mono text-sm font-medium">Blijft een andere bron achter?</dt>
            <dd className="mt-2 text-sm leading-relaxed text-muted-foreground">
              Volg gegevens van het CVE Program naar NVD, van GitHub naar OSV.dev en van CISA naar NVD. Zie welke waarden gelijk zijn, welke afwijken en hoe vers de overgenomen informatie is.
            </dd>
          </div>
          <div>
            <dt className="font-mono text-sm font-medium">Welke versies zijn kwetsbaar?</dt>
            <dd className="mt-2 text-sm leading-relaxed text-muted-foreground">
              Leg de versie-informatie van het CVE Program, NVD, GitHub en OSV.dev naast elkaar. Bekijk de oorspronkelijke lijsten en de versies die alle bekeken bronnen noemen.
            </dd>
          </div>
          <div>
            <dt className="font-mono text-sm font-medium">Waar staat nog een oude deadline?</dt>
            <dd className="mt-2 text-sm leading-relaxed text-muted-foreground">
              Na een wijziging bij CISA bekijken we openbare GitHub-meldingen over hetzelfde lek. Je ziet welke nog de oude datum tonen, welke de nieuwe hebben en welke beide laten zien.
            </dd>
          </div>
          <div>
            <dt className="font-mono text-sm font-medium">Hoe ernstig is het volgens elke bron?</dt>
            <dd className="mt-2 text-sm leading-relaxed text-muted-foreground">
              Bekijk CVSS-scores en -vectoren, het soort fout, de EPSS-score en informatie over ransomware. Ook latere aanpassingen van deze gegevens komen in beeld.
            </dd>
          </div>
          <div>
            <dt className="font-mono text-sm font-medium">Wat kun je verder onderzoeken?</dt>
            <dd className="mt-2 text-sm leading-relaxed text-muted-foreground">
              Zoek op een onderwerp naar recent gewijzigde meldingen en volg nieuwe verwijzingen naar andere nummers. Met “Zoek dieper” start je vanuit een resultaat meteen een nieuwe controle.
            </dd>
          </div>
        </dl>
        <div className="mt-7 border-t pt-5">
          <h3 className="text-sm font-semibold">Niet alleen een kort antwoord</h3>
          <p className="mt-2 text-sm leading-relaxed text-muted-foreground">
            Open elke vergelijking voor de oude en nieuwe waarden, ga naar de exacte bron en bekijk het ophaalmoment en controlegetal. Je kunt het resultaat bewaren, downloaden en met “Zoek dieper” direct een volgende controle starten.
          </p>
          <p className="mt-4 text-xs leading-relaxed text-muted-foreground">
            Beschikbare bronnen: CVE Program, NVD, GitHub Advisory Database, OSV.dev, CISA KEV, FIRST EPSS en openbare GitHub-meldingen.
          </p>
        </div>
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
              Zoeken kan nu even niet. Controleer je internetverbinding.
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
    </div>
  );
}
