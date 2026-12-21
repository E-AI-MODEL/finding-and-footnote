import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, Link } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { ArrowLeft } from "lucide-react";
import { z } from "zod";

import { Notice } from "@/components/sil/controls";
import { FindingView, TABS, type Tab } from "@/components/sil/FindingView";
import { ResultSkeleton, RunProgress } from "@/components/sil/RunProgress";
import { cancelRun, getRunResult, getRunStatus } from "@/lib/sil.functions";
import { isActive, OUTCOME, runStateText } from "@/lib/sil.labels";

export const Route = createFileRoute("/onderzoek/$id")({
  validateSearch: z.object({ tab: z.string().optional(), ref: z.string().optional() }),
  head: () => ({
    meta: [
      { title: "Resultaat | SIL Explorer" },
      { name: "description", content: "Voortgang en resultaat van een controle." },
      { property: "og:title", content: "Resultaat | SIL Explorer" },
      { property: "og:description", content: "Voortgang en resultaat van een controle." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
      { name: "robots", content: "noindex" },
    ],
  }),
  component: RunPage,
});

const primary = "press inline-flex h-11 items-center justify-center rounded-full bg-primary px-5 text-sm font-medium text-primary-foreground hover:bg-primary/90";
const secondary = "press inline-flex h-11 items-center justify-center rounded-full border border-input bg-card px-5 text-sm font-medium hover:bg-accent";

function NextSteps() {
  return (
    <>
      <Link to="/" className={primary}>
        Stel een nieuwe vraag
      </Link>
      <Link to="/onderzoeken" className={secondary}>
        Alle resultaten
      </Link>
    </>
  );
}

function RunPage() {
  const { id } = Route.useParams();
  const search = Route.useSearch();
  const tab: Tab = TABS.find((name) => name === search.tab) ?? "antwoord";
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
      return isActive(reply.data) ? 2000 : false;
    },
  });
  const run = status.data?.ok ? status.data.data : null;
  const active = run ? isActive(run) : false;
  const result = useQuery({
    queryKey: ["run", id, "result", run?.state, run?.progress.comparisons, run?.final_available],
    queryFn: () => fetchResult({ data: { id } }),
    enabled: Boolean(run && (run.partial_available || run.final_available)),
    placeholderData: (previous) => previous,
  });
  const stop = useMutation({
    mutationFn: () => cancel({ data: { id } }),
    onSettled: () => Promise.all([client.invalidateQueries({ queryKey: ["run", id] }), client.invalidateQueries({ queryKey: ["runs"] })]),
  });
  const finding = result.data?.ok ? result.data.data.finding : null;
  const back = (
    <Link to="/onderzoeken" className="press -ml-2 inline-flex h-9 items-center gap-1.5 rounded-full px-2 text-sm text-muted-foreground hover:text-foreground">
      <ArrowLeft className="size-4" aria-hidden="true" />
      Resultaten
    </Link>
  );

  if (status.isPending) {
    return (
      <div className="pt-4 sm:pt-8" role="status" aria-label="Resultaat laden">
        {back}
        <ResultSkeleton />
      </div>
    );
  }
  if (!run) {
    const problem = status.data && !status.data.ok ? status.data.problem : "backend_unavailable";
    return (
      <div className="pt-4 sm:pt-8">
        {back}
        <div className="mt-4">
          {problem === "not_found" ? (
            <Notice title="Dit resultaat is er niet meer" action={<NextSteps />}>
              Resultaten worden na drie dagen verwijderd.
            </Notice>
          ) : problem === "invalid_response" ? (
            <Notice title="Antwoord niet getoond" action={<NextSteps />}>
              Het antwoord kwam beschadigd binnen en is daarom niet getoond. Probeer het opnieuw.
            </Notice>
          ) : (
            <Notice title="Even niet bereikbaar" action={<NextSteps />}>
              De dienst die de bronnen ophaalt is niet bereikbaar. Probeer het later opnieuw.
            </Notice>
          )}
        </div>
      </div>
    );
  }

  const failed = run.outcome === "backend_error";
  const invalidResult = result.data && !result.data.ok;
  const ended = OUTCOME[run.outcome ?? "cancelled"];

  return (
    <div className="pt-4 sm:pt-8">
      {back}
      <div aria-live="polite" className="sr-only">
        {active ? runStateText(run) : `Klaar: ${ended.title}`}
      </div>

      {active && (
        <div className="mt-3 mb-8">
          <RunProgress run={run} stopping={stop.isPending} onStop={() => stop.mutate()} />
        </div>
      )}

      {!active && !finding && !result.isFetching && (
        <div className="mt-4">
          {invalidResult ? (
            <Notice title="Resultaat niet getoond" action={<NextSteps />}>
              Het resultaat kwam beschadigd binnen en is daarom niet getoond.
            </Notice>
          ) : (
            <Notice title={ended.title} action={<NextSteps />}>
              {ended.text || "Er is geen resultaat."}
            </Notice>
          )}
        </div>
      )}
      {!active && !finding && result.isFetching && <ResultSkeleton />}

      {finding && (
        <div className={active ? "" : "mt-3"}>
          {!active && failed && (
            <p role="alert" className="mb-5 rounded-2xl border border-brand/40 bg-card p-4 text-sm leading-relaxed">
              Er ging iets mis voordat de controle klaar was. Je ziet wat tot dan toe is gevonden.
            </p>
          )}
          <FindingView finding={finding} id={id} tab={tab} evidenceRef={search.ref} />
          {!active && (
            <div className="mt-10 flex flex-wrap gap-2 border-t pt-6">
              <NextSteps />
            </div>
          )}
        </div>
      )}
      {active && !finding && (
        <div>
          <p className="text-sm text-muted-foreground">De eerste resultaten verschijnen hier zodra ze klaar zijn.</p>
          <ResultSkeleton />
        </div>
      )}
    </div>
  );
}
