import { ExportPage } from "@/components/sil/AuditDetails";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";

import { AskResults } from "@/components/sil/AskResults";
import { PageHero, Panel } from "@/components/sil/PageHero";
import { Notice } from "@/components/sil/controls";
import { TiltList } from "@/components/sil/motion";
import { StorageNote } from "@/components/sil/StorageNote";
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

const newQuestion = "press inline-flex h-11 items-center justify-center gap-2 rounded-lg action px-5 text-sm font-medium";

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
        <p>Your earlier checks. This device keeps the newest 30 for three days, or longer if you save them. <Link to="/archive" className="font-medium text-foreground underline underline-offset-4">Research cases</Link></p>
      </PageHero>
      <div className="page-panels">
      <StorageNote />
      {(trace !== null || done.some((run) => run.final_available || run.partial_available)) && <AskResults ids={done.map((run) => run.id)} />}
      {runs.isPending && (
        <ul className="grid gap-2" aria-label="Loading results">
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
          <p className="mt-1 text-sm text-muted-foreground">Look up a product or CVE number, and the result shows here.</p>
          <Link to="/trace" className={`${newQuestion} mt-5`}>
            Look something up
          </Link>
        </div>
      )}
      {active.length > 0 && (
        <Panel id="running" title={`In progress (${active.length})`}>
          <TiltList className="grid gap-2">
            {active.map((run) => (
              <RunRow key={run.id} run={run} saved={saved.has(run.id)} />
            ))}
          </TiltList>
        </Panel>
      )}
      {done.length > 0 && (
        <Panel id="done" title={`Done (${done.length})`}>
          <TiltList className="grid gap-2">
            {done.map((run) => (
              <RunRow key={run.id} run={run} saved={saved.has(run.id)} />
            ))}
          </TiltList>
        </Panel>
      )}
      <Panel id="open-title" title="Open a report file">
        <label className="press inline-flex h-11 cursor-pointer items-center gap-2 rounded-lg border border-input bg-card px-4 text-sm font-medium hover:bg-accent focus-within:ring-3 focus-within:ring-ring">
          Choose a file (JSON)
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
        <p className="mt-2 text-xs leading-relaxed text-muted-foreground">A report that you or somebody else exported here.</p>
        {(open.isError || (open.isSuccess && !open.data?.ok)) && (
          <p role="alert" className="mt-2 rounded-2xl border border-brand/40 bg-card p-3.5 text-sm leading-relaxed">
            This file is not a SIL Explorer report, or it is damaged. It was not opened.
          </p>
        )}
      </Panel>
      {items.length > 0 && <ExportPage name="results" data={{ schema: "sil-explorer/page/v1", page: "results", runs: items, saved: [...saved] }} />}
      </div>
    </div>
  );
}
