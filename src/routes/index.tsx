import { useMutation } from "@tanstack/react-query";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useState, type FormEvent } from "react";

import { Button } from "@/components/ui/button";
import { startRun } from "@/lib/sil.functions";
import type { BackendProblem } from "@/lib/sil.schema";

export const Route = createFileRoute("/")({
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
  "Kwam de aangepaste deadline ook in andere publicaties terecht?",
  "Beschrijven deze bronnen dezelfde getroffen softwareversies?",
  "Is de gewijzigde beveiligingsinstructie ook elders overgenomen?",
];

const PROBLEM: Record<BackendProblem, string> = {
  not_configured:
    "Live onderzoek is nu niet beschikbaar: de onderzoeksdienst is nog niet gekoppeld. Er worden geen eerdere voorbeelden in de plaats getoond.",
  backend_unavailable:
    "Live onderzoek is nu niet beschikbaar: de onderzoeksdienst is niet bereikbaar. Er worden geen eerdere voorbeelden in de plaats getoond.",
  busy: "Er lopen op dit moment te veel onderzoeken. Probeer het over enkele minuten opnieuw.",
  rejected: "Deze vraag kon niet worden verwerkt. Stel een vraag van 3 tot 600 tekens.",
  not_found: "Het onderzoek is niet gevonden.",
  invalid_response: "De onderzoeksdienst gaf een antwoord dat niet aan de afspraken voldoet. Het is niet getoond.",
};

function Home() {
  const [question, setQuestion] = useState("");
  const navigate = useNavigate();
  const start = useServerFn(startRun);
  const run = useMutation({
    mutationFn: (q: string) => start({ data: { question: q } }),
    onSuccess: async (reply) => {
      if (reply.ok) await navigate({ to: "/onderzoek/$id", params: { id: reply.data.id } });
    },
  });
  const problem = run.data && !run.data.ok ? PROBLEM[run.data.problem] : run.isError ? PROBLEM.backend_unavailable : null;
  const tooShort = question.trim().length < 3;

  function submit(event: FormEvent) {
    event.preventDefault();
    if (!tooShort && !run.isPending) run.mutate(question.trim());
  }

  return (
    <div className="mx-auto max-w-2xl pt-16 sm:pt-28">
      <h1 className="font-serif text-4xl font-semibold leading-tight tracking-tight sm:text-5xl">
        Is de wijziging ook daar aangekomen?
      </h1>
      <p className="mt-5 text-lg text-muted-foreground">
        Beveiligingsinformatie wordt gepubliceerd, overgenomen en opnieuw verspreid. Stel een vraag en bekijk wat
        de openbare records laten zien.
      </p>

      <form onSubmit={submit} className="mt-10" noValidate>
        <label htmlFor="vraag" className="text-sm font-medium">
          Je vraag
        </label>
        <div className="mt-2 flex flex-col gap-3 sm:flex-row">
          <input
            id="vraag"
            name="vraag"
            type="text"
            value={question}
            maxLength={600}
            autoComplete="off"
            onChange={(e) => setQuestion(e.target.value)}
            placeholder="Stel een vraag, voer een identifier in of noem twee publicaties."
            aria-describedby={problem ? "vraag-melding" : "vraag-hulp"}
            className="h-12 min-w-0 flex-1 rounded-md border border-input bg-card px-4 text-base placeholder:text-muted-foreground"
          />
          <Button type="submit" size="lg" className="h-12 shadow-none" disabled={tooShort || run.isPending}>
            {run.isPending ? "Bezig met starten…" : "Zoek in bronnen"}
          </Button>
        </div>
        <p id="vraag-hulp" className="mt-2 text-sm text-muted-foreground">
          Noem een identifier zoals CVE-2021-44228 voor een gericht onderzoek. Een onderzoek duurt hooguit vijf minuten.
        </p>
        <div aria-live="polite">
          {problem && (
            <p id="vraag-melding" role="alert" className="mt-4 border-l-2 border-accent pl-3 text-sm">
              {problem}
            </p>
          )}
        </div>
      </form>

      <section aria-labelledby="voorbeelden" className="mt-12">
        <h2 id="voorbeelden" className="text-sm font-medium text-muted-foreground">
          Voorbeeldvragen
        </h2>
        <ul className="mt-3 divide-y border-y">
          {EXAMPLES.map((example) => (
            <li key={example}>
              <button
                type="button"
                onClick={() => {
                  setQuestion(example);
                  document.getElementById("vraag")?.focus();
                }}
                className="w-full cursor-pointer py-3 text-left font-serif text-lg hover:text-accent"
              >
                {example}
              </button>
            </li>
          ))}
        </ul>
      </section>

      <p className="mt-10">
        <Link to="/eerder-onderzoek" className="underline underline-offset-4 hover:text-accent">
          Bekijk eerder onderzoek
        </Link>
      </p>
    </div>
  );
}
