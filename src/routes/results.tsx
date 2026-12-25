import { ExportPage } from "@/components/sil/AuditDetails";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";

import { AskResults } from "@/components/sil/AskResults";
import { PageHero } from "@/components/sil/PageHero";
import { Notice } from "@/components/sil/controls";
import { TiltList } from "@/components/sil/motion";
import { RunRow, RunRowSkeleton } from "@/components/sil/RunList";
import { importFinding, listRuns } from "@/lib/sil.engine";
import { readReportBundle, verifyAuditDigest, verifyProjection } from "@/lib/sil.report";
import { isActive } from "@/lib/sil.labels";
import { useTrace } from "@/lib/sil.trace.store";

export const Route = createFileRoute("/results")({
  head: () => ({
    meta: [
      { title: "Saved results | SIL Explorer" },
      { name: "description", content: "Your running and finished checks." },
      { property: "og:title", content: "Saved results | SIL Explorer" },
      { property: "og:description", content: "Your running and finished checks." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
      { name: "robots", content: "noindex" },
    ],
  }),
  component: RunsPage,
});

const newQuestion = "press inline-flex h-11 items-center justify-center gap-2 rounded-lg bg-primary px-5 text-sm font-medium text-primary-foreground hover:bg-primary/90";

function RunsPage() {
  const runs = useQuery({
    queryKey: ["runs"],
    queryFn: () => listRuns(),
    refetchInterval: (query) => {
      const reply = query.state.data;
      return reply?.ok && reply.data.runs.some(isActive) ? 3000 : false;
    },
  });
  const { trace } = useTrace();
  const navigate = useNavigate();
  const client = useQueryClient();
  const open = useMutation({
    mutationFn: async (file: File) => {
      const text = file.size <= 64_000_000 ? await file.text() : "";
      const report = readReportBundle(text);
      return report && await verifyAuditDigest(report.finding) && await verifyProjection(text) ? importFinding({ data: report }) : null;
    },
    onSuccess: async (reply) => {
      if (!reply?.ok) return;
      void client.invalidateQueries({ queryKey: ["runs"] });
      await navigate({ to: "/result/$id", params: { id: reply.data.id } });
    },
  });
  const items = runs.data?.ok ? runs.data.data.runs : [];
  const saved = new Set(runs.data?.ok ? runs.data.data.saved : []);
  const active = items.filter(isActive);
  const done = items.filter((run) => !isActive(run));

  return (
    <div>
      <PageHero title="Saved results">
        <p>Your reports, receipts attached. Every value still links back to its source. This device keeps your 30 most recent results for three days, or longer if you save them. We don’t store what you typed. <Link to="/archive" className="font-medium text-foreground underline underline-offset-4">Dossier archive</Link></p>
      </PageHero>
      <div className="page-panels">
      {(trace !== null || done.some((run) => run.final_available || run.partial_available)) && <AskResults ids={done.map((run) => run.id)} />}
      <div className="panel"><div className="panel-body">
      <div>
        <label className="press inline-flex h-11 cursor-pointer items-center gap-2 rounded-lg border border-input bg-card px-4 text-sm font-medium hover:bg-accent focus-within:ring-3 focus-within:ring-ring">
          Open a report (JSON)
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
        <p className="mt-2 text-xs leading-relaxed text-muted-foreground">Opening a report does not run a new search.</p>
        {(open.isError || (open.isSuccess && !open.data?.ok)) && (
          <p role="alert" className="mt-2 rounded-2xl border border-brand/40 bg-card p-3.5 text-sm leading-relaxed">
            This file is not a SIL Explorer report, or it is damaged. It was not opened.
          </p>
        )}
      </div>

      {runs.isPending && (
        <ul className="mt-6 grid gap-2" aria-label="Loading results">
          <RunRowSkeleton />
          <RunRowSkeleton />
          <RunRowSkeleton />
        </ul>
      )}
      {(runs.isError || (runs.data && !runs.data.ok)) && (
        <div className="mt-6">
          <Notice title="Unreachable right now">
            The list cannot be loaded right now. Try again later.
          </Notice>
        </div>
      )}
      {runs.data?.ok && items.length === 0 && (
        <div className="mt-6 rounded-2xl border border-dashed p-8 text-center">
          <p className="text-lg font-semibold">No results yet</p>
          <p className="mt-1 text-sm text-muted-foreground">Run a check or open a JSON report.</p>
          <Link to="/trace" className={`${newQuestion} mt-5`}>
            Start a trace
          </Link>
        </div>
      )}
      {active.length > 0 && (
        <section aria-labelledby="running" className="mt-7 animate-in fade-in duration-500">
          <h2 id="running" className="text-sm font-semibold">
            In progress ({active.length})
          </h2>
          <TiltList className="mt-3 grid gap-2">
            {active.map((run) => (
              <RunRow key={run.id} run={run} saved={saved.has(run.id)} />
            ))}
          </TiltList>
        </section>
      )}
      {done.length > 0 && (
        <section aria-labelledby="done" className="mt-7 animate-in fade-in duration-500">
          <h2 id="done" className="text-sm font-semibold">
            Done ({done.length})
          </h2>
          <TiltList className="mt-3 grid gap-2">
            {done.map((run) => (
              <RunRow key={run.id} run={run} saved={saved.has(run.id)} />
            ))}
          </TiltList>
        </section>
      )}
      <ExportPage name="results" data={{ schema: "sil-explorer/page/v1", page: "results", runs: items, saved: [...saved] }} disabled={!runs.data?.ok} />
      </div></div>
      </div>
    </div>
  );
}
