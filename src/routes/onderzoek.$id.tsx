import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, Link } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";

import { Button } from "@/components/ui/button";
import { FindingView, OUTCOME } from "@/components/sil/FindingView";
import { cancelRun, getRunResult, getRunStatus } from "@/lib/sil.functions";

export const Route = createFileRoute("/onderzoek/$id")({
  head: () => ({
    meta: [
      { title: "Onderzoek | SIL Explorer" },
      { name: "description", content: "Voortgang en resultaat van een onderzoek in openbare beveiligingsbronnen." },
      { property: "og:title", content: "Onderzoek | SIL Explorer" },
      { property: "og:description", content: "Voortgang en resultaat van een onderzoek in openbare beveiligingsbronnen." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
      { name: "robots", content: "noindex" },
    ],
  }),
  component: RunPage,
});

const STEPS = [
  ["preparing", "Onderzoek voorbereiden"],
  ["searching", "Bronnen zoeken"],
  ["fetching", "Publicaties ophalen"],
  ["comparing", "Versies vergelijken"],
  ["checking", "Bevindingen controleren"],
] as const;

function Notice({ title, text }: { title: string; text: string }) {
  return (
    <div role="alert" className="border-l-2 border-accent pl-5">
      <h1 className="font-serif text-2xl font-semibold">{title}</h1>
      <p className="mt-2">{text}</p>
      <p className="mt-6">
        <Link to="/" className="underline underline-offset-4">
          Stel een nieuwe vraag
        </Link>
      </p>
    </div>
  );
}

function RunPage() {
  const { id } = Route.useParams();
  const client = useQueryClient();
  const fetchStatus = useServerFn(getRunStatus);
  const fetchResult = useServerFn(getRunResult);
  const cancel = useServerFn(cancelRun);

  const status = useQuery({
    queryKey: ["run", id, "status"],
    queryFn: () => fetchStatus({ data: { id } }),
    refetchInterval: (q) => {
      const reply = q.state.data;
      if (!reply) return 2000;
      if (!reply.ok) return reply.problem === "backend_unavailable" ? 5000 : false;
      return reply.data.state === "queued" || reply.data.state === "running" ? 2000 : false;
    },
  });
  const run = status.data?.ok ? status.data.data : null;
  const active = run?.state === "queued" || run?.state === "running";
  const result = useQuery({
    queryKey: ["run", id, "result", run?.state, run?.progress.comparisons, run?.final_available],
    queryFn: () => fetchResult({ data: { id } }),
    enabled: Boolean(run && (run.partial_available || run.final_available)),
    placeholderData: (previous) => previous,
  });
  const stop = useMutation({
    mutationFn: () => cancel({ data: { id } }),
    onSettled: () => client.invalidateQueries({ queryKey: ["run", id] }),
  });
  const finding = result.data?.ok ? result.data.data.finding : null;

  if (status.isPending) {
    return (
      <p className="pt-16" role="status">
        Onderzoek laden…
      </p>
    );
  }
  if (status.isError || (status.data && !status.data.ok)) {
    const problem = status.data && !status.data.ok ? status.data.problem : "backend_unavailable";
    return (
      <div className="pt-16">
        {problem === "not_found" ? (
          <Notice title="Onderzoek niet gevonden" text="Dit onderzoek bestaat niet of is na de bewaartermijn verwijderd." />
        ) : problem === "invalid_response" ? (
          <Notice title="Antwoord niet getoond" text="De onderzoeksdienst gaf een antwoord dat niet aan de afspraken voldoet. Het is niet getoond." />
        ) : (
          <Notice
            title="Onderzoeksdienst niet beschikbaar"
            text="De onderzoeksdienst is nu niet bereikbaar. Er is geen resultaat en er wordt geen eerder voorbeeld in de plaats getoond."
          />
        )}
      </div>
    );
  }
  if (!run) return null;

  const stepIndex = STEPS.findIndex(([key]) => key === run.phase);
  const ended = !active;
  const failed = run.outcome === "backend_error";
  const invalidResult = result.data && !result.data.ok;

  return (
    <div className="pt-12">
      <div aria-live="polite" className="sr-only">
        {active ? run.phase_label : `Onderzoek beëindigd: ${OUTCOME[run.outcome ?? "completed"]?.title ?? ""}`}
      </div>

      {active && (
        <section aria-labelledby="voortgang" className="mb-12 border-b pb-8">
          <div className="grid grid-cols-[minmax(0,1fr)_auto] items-start gap-4">
            <div>
              <h1 id="voortgang" className="font-serif text-2xl font-semibold">
                {run.state === "queued" ? "In de wachtrij" : run.phase_label}
              </h1>
              <p className="mt-1 text-sm text-muted-foreground">
                {run.progress.requests} verzoeken aan bronnen · {run.progress.records} records opgehaald · ronde{" "}
                {Math.max(run.progress.round, 1)}
              </p>
            </div>
            <Button
              variant="outline"
              className="shadow-none"
              onClick={() => stop.mutate()}
              disabled={stop.isPending || run.cancel_requested}
            >
              {run.cancel_requested || stop.isPending ? "Bezig met stoppen…" : "Stop onderzoek"}
            </Button>
          </div>
          <ol className="mt-6 grid grid-cols-1 gap-2 text-sm sm:grid-cols-5">
            {STEPS.map(([key, label], i) => {
              const current = run.state === "running" && i === stepIndex;
              return (
                <li
                  key={key}
                  aria-current={current ? "step" : undefined}
                  className={`border-t-2 pt-2 ${current ? "border-accent font-semibold" : "border-border text-muted-foreground"}`}
                >
                  {current && (
                    <span aria-hidden="true" className="mr-1.5 inline-block size-2 animate-pulse rounded-full bg-accent" />
                  )}
                  {label}
                  {current && <span className="sr-only"> (nu bezig)</span>}
                </li>
              );
            })}
          </ol>
          <p className="mt-4 text-xs text-muted-foreground">
            De stappen kunnen zich herhalen: na een vergelijking volgt soms een nieuwe zoekronde.
          </p>
        </section>
      )}

      {ended && failed && !finding && (
        <Notice title={OUTCOME["backend_error"]?.title ?? ""} text={OUTCOME["backend_error"]?.text ?? ""} />
      )}
      {ended && !failed && !finding && !result.isFetching && !invalidResult && (
        <Notice
          title={OUTCOME[run.outcome ?? "cancelled"]?.title ?? "Onderzoek beëindigd"}
          text={OUTCOME[run.outcome ?? "cancelled"]?.text || "Er is geen gecontroleerd resultaat beschikbaar."}
        />
      )}
      {invalidResult && (
        <Notice title="Resultaat niet getoond" text="Het resultaat voldeed niet aan de afspraken voor openbare antwoorden en is daarom niet getoond." />
      )}

      {finding && (
        <>
          {ended && failed && (
            <p role="alert" className="mb-8 border-l-2 border-accent pl-4 text-sm">
              Het onderzoek is afgebroken door een storing. Hieronder staat het laatste gecontroleerde tussenresultaat.
            </p>
          )}
          <FindingView finding={finding} />
          {ended && (
            <p className="mt-12">
              <Link to="/" className="underline underline-offset-4">
                Stel een nieuwe vraag
              </Link>
            </p>
          )}
        </>
      )}
      {active && !finding && (
        <p className="text-muted-foreground">Zodra de eerste vergelijkingen zijn gecontroleerd, verschijnen ze hier.</p>
      )}
    </div>
  );
}
