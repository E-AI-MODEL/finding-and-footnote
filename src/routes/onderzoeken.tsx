import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { FileUp, Plus } from "lucide-react";

import { Notice } from "@/components/sil/controls";
import { Magnetic, TiltList } from "@/components/sil/motion";
import { RunRow, RunRowSkeleton } from "@/components/sil/RunList";
import { importFinding, listRuns } from "@/lib/sil.engine";
import { readReport } from "@/lib/sil.report";
import { isActive } from "@/lib/sil.labels";

export const Route = createFileRoute("/onderzoeken")({
  head: () => ({
    meta: [
      { title: "Resultaten | SIL Explorer" },
      { name: "description", content: "Je lopende en eerdere controles." },
      { property: "og:title", content: "Resultaten | SIL Explorer" },
      { property: "og:description", content: "Je lopende en eerdere controles." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
      { name: "robots", content: "noindex" },
    ],
  }),
  component: RunsPage,
});

const newQuestion = "press inline-flex h-11 items-center justify-center gap-2 rounded-full bg-primary px-5 text-sm font-medium text-primary-foreground hover:bg-primary/90";

function RunsPage() {
  const runs = useQuery({
    queryKey: ["runs"],
    queryFn: () => listRuns(),
    refetchInterval: (query) => {
      const reply = query.state.data;
      return reply?.ok && reply.data.runs.some(isActive) ? 3000 : false;
    },
  });
  const navigate = useNavigate();
  const client = useQueryClient();
  const open = useMutation({
    mutationFn: async (file: File) => {
      const finding = file.size <= 5_000_000 ? readReport(await file.text()) : null;
      return finding ? importFinding({ data: { finding } }) : null;
    },
    onSuccess: async (reply) => {
      if (!reply?.ok) return;
      void client.invalidateQueries({ queryKey: ["runs"] });
      await navigate({ to: "/onderzoek/$id", params: { id: reply.data.id } });
    },
  });
  const items = runs.data?.ok ? runs.data.data.runs : [];
  const saved = new Set(runs.data?.ok ? runs.data.data.saved : []);
  const active = items.filter(isActive);
  const done = items.filter((run) => !isActive(run));

  return (
    <div className="mx-auto max-w-2xl pt-8 sm:pt-14">
      <div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3">
        <h1 className="font-serif text-3xl font-semibold tracking-tight sm:text-4xl">Resultaten</h1>
        <Magnetic className="-m-2 p-2">
          <Link to="/" className={newQuestion}>
            <Plus className="size-4" aria-hidden="true" />
            Nieuwe vraag
          </Link>
        </Magnetic>
      </div>
      <p className="mt-2 text-sm leading-relaxed text-muted-foreground">
        Resultaten blijven drie dagen staan. Tik bij een resultaat op het hartje om het te houden. Je vraag zelf slaan we niet op.
      </p>

      <div className="mt-4">
        <label className="press inline-flex h-11 cursor-pointer items-center gap-2 rounded-full border border-input bg-card px-4 text-sm font-medium hover:bg-accent focus-within:ring-3 focus-within:ring-ring">
          <FileUp className="size-4" aria-hidden="true" />
          Open een verslag (JSON)
          <input
            type="file"
            accept="application/json,.json"
            className="sr-only"
            onChange={(event) => {
              const file = event.target.files?.[0];
              if (file) open.mutate(file);
              event.target.value = "";
            }}
          />
        </label>
        <p className="mt-2 text-xs leading-relaxed text-muted-foreground">Een gedeeld verslag opent zoals het is opgeslagen. Er wordt niets opnieuw opgevraagd.</p>
        {(open.isError || (open.isSuccess && !open.data?.ok)) && (
          <p role="alert" className="mt-2 rounded-2xl border border-brand/40 bg-card p-3.5 text-sm leading-relaxed">
            Dit bestand is geen verslag van SIL Explorer, of het is beschadigd. Het is niet geopend.
          </p>
        )}
      </div>

      {runs.isPending && (
        <ul className="mt-6 grid gap-2" aria-label="Resultaten laden">
          <RunRowSkeleton />
          <RunRowSkeleton />
          <RunRowSkeleton />
        </ul>
      )}
      {(runs.isError || (runs.data && !runs.data.ok)) && (
        <div className="mt-6">
          <Notice title="Even niet bereikbaar">
            De lijst kan nu niet worden opgehaald. Probeer het later opnieuw.
          </Notice>
        </div>
      )}
      {runs.data?.ok && items.length === 0 && (
        <div className="mt-6 rounded-2xl border border-dashed p-8 text-center">
          <p className="font-serif text-xl font-semibold">Nog geen resultaten</p>
          <p className="mt-1 text-sm text-muted-foreground">Stel je eerste vraag. Het antwoord komt hier te staan.</p>
          <Link to="/" className={`${newQuestion} mt-5`}>
            Stel een vraag
          </Link>
        </div>
      )}
      {active.length > 0 && (
        <section aria-labelledby="lopend" className="mt-7 animate-in fade-in duration-500">
          <h2 id="lopend" className="text-sm font-semibold">
            Bezig ({active.length})
          </h2>
          <TiltList className="mt-3 grid gap-2">
            {active.map((run) => (
              <RunRow key={run.id} run={run} saved={saved.has(run.id)} />
            ))}
          </TiltList>
        </section>
      )}
      {done.length > 0 && (
        <section aria-labelledby="klaar" className="mt-7 animate-in fade-in duration-500">
          <h2 id="klaar" className="text-sm font-semibold">
            Klaar ({done.length})
          </h2>
          <TiltList className="mt-3 grid gap-2">
            {done.map((run) => (
              <RunRow key={run.id} run={run} saved={saved.has(run.id)} />
            ))}
          </TiltList>
        </section>
      )}
    </div>
  );
}
