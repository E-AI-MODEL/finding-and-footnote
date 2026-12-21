import { useQuery } from "@tanstack/react-query";
import { createFileRoute, Link } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { Plus } from "lucide-react";

import { Notice } from "@/components/sil/controls";
import { RunRow, RunRowSkeleton } from "@/components/sil/RunList";
import { listRuns } from "@/lib/sil.functions";
import { isActive } from "@/lib/sil.labels";

export const Route = createFileRoute("/onderzoeken")({
  head: () => ({
    meta: [
      { title: "Onderzoeken | SIL Explorer" },
      { name: "description", content: "Lopende en recent uitgevoerde onderzoeken in openbare beveiligingsbronnen." },
      { property: "og:title", content: "Onderzoeken | SIL Explorer" },
      { property: "og:description", content: "Lopende en recent uitgevoerde onderzoeken in openbare beveiligingsbronnen." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
      { name: "robots", content: "noindex" },
    ],
  }),
  component: RunsPage,
});

const newQuestion = "press inline-flex h-11 items-center justify-center gap-2 rounded-full bg-primary px-5 text-sm font-medium text-primary-foreground hover:bg-primary/90";

function RunsPage() {
  const list = useServerFn(listRuns);
  const runs = useQuery({
    queryKey: ["runs"],
    queryFn: () => list(),
    refetchInterval: (query) => {
      const reply = query.state.data;
      return reply?.ok && reply.data.runs.some(isActive) ? 3000 : false;
    },
  });
  const items = runs.data?.ok ? runs.data.data.runs : [];
  const active = items.filter(isActive);
  const done = items.filter((run) => !isActive(run));

  return (
    <div className="mx-auto max-w-2xl pt-8 sm:pt-14">
      <div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3">
        <h1 className="font-serif text-3xl font-semibold tracking-tight sm:text-4xl">Onderzoeken</h1>
        <Link to="/" className={newQuestion}>
          <Plus className="size-4" aria-hidden="true" />
          Nieuwe vraag
        </Link>
      </div>
      <p className="mt-2 text-sm leading-relaxed text-muted-foreground">
        Onderzoeken blijven drie dagen staan en verdwijnen daarna met hun bewijs. De tekst van je vraag wordt niet bewaard, alleen wat eruit is afgeleid.
      </p>

      {runs.isPending && (
        <ul className="mt-6 grid gap-2" aria-label="Onderzoeken laden">
          <RunRowSkeleton />
          <RunRowSkeleton />
          <RunRowSkeleton />
        </ul>
      )}
      {(runs.isError || (runs.data && !runs.data.ok)) && (
        <div className="mt-6">
          <Notice title="Onderzoeksdienst niet bereikbaar">
            De lijst kan nu niet worden opgehaald. Er worden geen eerdere voorbeelden in de plaats getoond.
          </Notice>
        </div>
      )}
      {runs.data?.ok && items.length === 0 && (
        <div className="mt-6 rounded-2xl border border-dashed p-8 text-center">
          <p className="font-serif text-xl font-semibold">Nog geen onderzoeken</p>
          <p className="mt-1 text-sm text-muted-foreground">Stel je eerste vraag; het resultaat verschijnt hier.</p>
          <Link to="/" className={`${newQuestion} mt-5`}>
            Stel een vraag
          </Link>
        </div>
      )}
      {active.length > 0 && (
        <section aria-labelledby="lopend" className="mt-7 animate-in fade-in duration-500">
          <h2 id="lopend" className="text-sm font-semibold">
            Loopt nu ({active.length})
          </h2>
          <ul className="mt-3 grid gap-2">
            {active.map((run) => (
              <RunRow key={run.id} run={run} />
            ))}
          </ul>
        </section>
      )}
      {done.length > 0 && (
        <section aria-labelledby="klaar" className="mt-7 animate-in fade-in duration-500">
          <h2 id="klaar" className="text-sm font-semibold">
            Beëindigd ({done.length})
          </h2>
          <ul className="mt-3 grid gap-2">
            {done.map((run) => (
              <RunRow key={run.id} run={run} />
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
