import type { ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createFileRoute, Link } from "@tanstack/react-router";
import { z } from "zod";

import { Notice } from "@/components/sil/controls";
import { DeeperGain } from "@/components/sil/DeeperGain";
import { ExportMenu } from "@/components/sil/ExportMenu";
import { FindingView } from "@/components/sil/FindingView";
import { Disclosure } from "@/components/sil/Disclosure";
import { HighAlert } from "@/components/sil/HighAlert";
import { useStartSearch } from "@/components/sil/Leads";
import { SaveButton } from "@/components/sil/motion";
import { ResultSkeleton, RunProgress } from "@/components/sil/RunProgress";
import { deeperGain } from "@/lib/deep-search";
import { cancelRun, getRunChain, getRunResult, getRunStatus, isSaved, setSaved } from "@/lib/sil.engine";
import { repeatRun } from "@/lib/sil.format";
import { endedText, isActive, runStateText, runTitle, statusPill, type Pill } from "@/lib/sil.labels";

export const Route = createFileRoute("/result/$id")({
  validateSearch: z.object({ ref: z.string().optional(), proof: z.boolean().optional() }),
  head: () => ({
    meta: [
      { title: "Result | SIL Explorer" },
      { name: "description", content: "Progress and result of a check across public vulnerability sources." },
      { property: "og:title", content: "Result | SIL Explorer" },
      { property: "og:description", content: "Progress and result of a check across public vulnerability sources." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
      { name: "robots", content: "noindex" },
    ],
  }),
  component: RunPage,
});

const primary = "press inline-flex h-10 items-center justify-center rounded-lg bg-primary px-4 text-sm font-medium text-primary-foreground hover:bg-primary/90";
const secondary = "press inline-flex h-10 items-center justify-center rounded-lg border border-input bg-card px-4 text-sm font-medium hover:bg-accent";

/** While a check runs, what is ready so far waits behind one line, so the status stays the only thing to read. */
function Interim({ active, children }: { active: boolean; children: ReactNode }) {
  return active ? <Disclosure label="See what is ready so far" className="panel mt-4 p-1.5">{children}</Disclosure> : children;
}

function NextSteps() {
  return (
    <>
      <Link to="/trace" className={primary}>
        New query
      </Link>
      <Link to="/results" className={secondary}>
        Saved results
      </Link>
    </>
  );
}

const TONE: Record<Pill["tone"], string> = {
  ok: "border-input bg-secondary",
  warn: "border-brand bg-brand-soft text-brand",
  busy: "border-input bg-card",
  muted: "border-input bg-card text-muted-foreground",
};

/** The queried ID and the one status of the run, in the top bar. */
function ContextStrip({ label, pill }: { label: string; pill: Pill }) {
  return (
    <>
      <span className="min-w-0 break-words font-mono text-[13px] font-medium">
        {label}
      </span>
      <span className={`inline-flex min-h-6 items-center border px-2 text-xs font-medium ${TONE[pill.tone]}`}>
        {pill.text}
      </span>
    </>
  );
}

function RunPage() {
  const { id } = Route.useParams();
  const search = Route.useSearch();
  const navigate = Route.useNavigate();
  const client = useQueryClient();
  const again = useStartSearch();

  const status = useQuery({
    queryKey: ["run", id, "status"],
    queryFn: () => getRunStatus({ data: { id } }),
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
    queryFn: () => getRunResult({ data: { id } }),
    enabled: Boolean(run && (run.partial_available || run.final_available)),
    placeholderData: (previous) => previous,
  });
  const stop = useMutation({
    mutationFn: () => cancelRun({ data: { id } }),
    onSettled: () => Promise.all([client.invalidateQueries({ queryKey: ["run", id] }), client.invalidateQueries({ queryKey: ["runs"] })]),
  });
  const saved = useQuery({ queryKey: ["run", id, "saved"], queryFn: () => isSaved({ data: { id } }) });
  const chain = useQuery({ queryKey: ["run", id, "chain"], queryFn: () => getRunChain({ data: { id } }), staleTime: 0 });
  const parentId = chain.data?.parent ?? null;
  const before = useQuery({
    queryKey: ["run", parentId, "result", "before"],
    queryFn: () => getRunResult({ data: { id: parentId ?? "" } }),
    enabled: parentId !== null,
  });
  const keep = useMutation({
    mutationFn: (on: boolean) => setSaved({ data: { id, on } }),
    onSuccess: (now) => {
      client.setQueryData(["run", id, "saved"], now);
      return client.invalidateQueries({ queryKey: ["runs"] });
    },
  });
  const finding = result.data?.ok ? result.data.data.finding : null;
  const earlier = before.data?.ok ? before.data.data.finding : null;

  if (status.isPending) {
    return (
      <div className="pt-4" role="status" aria-label="Loading result">
        <ResultSkeleton />
      </div>
    );
  }
  if (!run) {
    const problem = status.data && !status.data.ok ? status.data.problem : "backend_unavailable";
    return (
      <div className="pt-6">
        {problem === "not_found" ? (
          <Notice title="This result is no longer here" action={<NextSteps />}>
            Results are removed after three days, or when 30 newer ones exist, unless you save them.
          </Notice>
        ) : problem === "invalid_response" ? (
          <Notice title="Result not shown" action={<NextSteps />}>
            The response arrived damaged and is not shown. Try again.
          </Notice>
        ) : (
          <Notice title="Unreachable right now" action={<NextSteps />}>
            The check could not start. Check your internet connection and try again.
          </Notice>
        )}
      </div>
    );
  }

  const failed = run.outcome === "backend_error";
  const invalidResult = result.data && !result.data.ok;
  const ended = endedText(run);
  const cutOff = !active && run.state === "interrupted";
  // One status at a time: a running check is in progress, whatever interim result it already shows.
  const pill: Pill = cutOff ? { text: ended.title, tone: "warn" } : statusPill(active ? null : (run.outcome ?? "cancelled"), active, Boolean(finding?.fixes?.length));
  const rerun = repeatRun(finding ? finding.scope : run.scope);

  return (
    <div>
      <section aria-label="Run status and actions" className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b py-3">
        <div className="flex min-w-0 flex-wrap items-center gap-2"><ContextStrip label={runTitle(run.scope)} pill={pill} /></div>
        <div className="flex min-w-0 flex-wrap items-center gap-1">
          {!active && finding && saved.data !== undefined && <SaveButton on={keep.isPending ? keep.variables : saved.data} busy={keep.isPending} onChange={(on) => keep.mutate(on)} />}
          {finding && chain.data && <ExportMenu finding={finding} engine={chain.data.report_engine} id={id} imported={chain.data.imported} onAgain={!active && finding.final && rerun && again.busy === null ? () => again.repeat(rerun) : null} />}
        </div>
      </section>
      <div aria-live="polite" className="sr-only">
        {active ? runStateText(run) : `Done: ${pill.text}`}
      </div>

      {active && (
        <div className="pt-4">
          <RunProgress run={run} stopping={stop.isPending} onStop={() => stop.mutate()} />
          {finding && <HighAlert finding={finding} className="mt-4" />}
        </div>
      )}

      {!active && !finding && !result.isFetching && (
        <div className="pt-6">
          {invalidResult ? (
            <Notice title="Result not shown" action={<NextSteps />}>
              The result arrived damaged and is not shown.
            </Notice>
          ) : (
            <Notice title={ended.title} action={<NextSteps />}>
              {ended.text || "There is no result."}
            </Notice>
          )}
        </div>
      )}
      {!active && !finding && result.isFetching && <ResultSkeleton />}

      {finding && (
        <div>
          {!active && failed && (
            <p role="alert" className="mt-4 rounded-2xl border border-brand/40 bg-card p-3.5 text-sm leading-relaxed">
              {cutOff ? ended.text : "Something went wrong before the check finished."} You see what was found until then.
            </p>
          )}
          {parentId && (
            <div className="pt-4">
              <DeeperGain parentId={parentId} gain={!active && finding.final && earlier ? deeperGain(earlier, finding) : null} />
            </div>
          )}
          {chain.data?.imported && (
            <p className="mt-4 rounded-2xl border bg-card p-3 text-[13px] leading-relaxed">
              <span className="font-semibold">Opened from a report file.</span> You see what the file holds. Nothing was requested from the sources again.
            </p>
          )}
          <Interim active={active}>
          <FindingView
            finding={finding}
            id={id}
            evidenceRef={search.ref}
            explored={chain.data?.explored}
            imported={chain.data?.imported === true}
            engine={chain.data?.report_engine}
            active={active}
            proof={search.proof === true}
            onProof={(on) => void navigate({ to: ".", search: (prev) => ({ ...prev, proof: on ? true : undefined }), replace: true, resetScroll: false })}
            onEvidence={(ref) => void navigate({ to: ".", search: (prev) => ({ ...prev, ref }), hash: "evidence", replace: true, resetScroll: false })}
          />
          </Interim>
        </div>
      )}
      {active && !finding && (
        <div>
          <p className="mt-4 text-sm text-muted-foreground">Your result appears here when the check is done.</p>
        </div>
      )}
    </div>
  );
}
