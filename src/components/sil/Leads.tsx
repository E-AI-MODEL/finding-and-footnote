import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";

import { startRun } from "@/lib/sil.engine";
import type { Repeat } from "@/lib/sil.format";
import type { Origin } from "@/lib/sil.schema";
import { PROBLEM } from "@/lib/sil.labels";

type StartInput = Repeat & { parentId?: string; gap?: string; origin?: Origin };

/** Starts a search from anywhere in a result and opens it. With an `origin` the reader stays at that item, and the outcome comes back there. */
export function useStartSearch() {
  const navigate = useNavigate();
  const client = useQueryClient();
  const run = useMutation({
    mutationFn: (data: StartInput) => startRun({ data }),
    onSuccess: async (reply, sent) => {
      if (!reply.ok) return;
      await client.invalidateQueries({ queryKey: ["runs"] });
      if (sent.origin) return;
      await navigate({ to: "/result/$id", params: { id: reply.data.id } });
    },
  });
  const busy = run.isPending || Boolean(run.data?.ok && !run.variables?.origin);
  return {
    start: (question: string, parentId?: string, origin?: Origin) => {
      if (!busy) run.mutate({ question, ...(parentId ? { parentId } : {}), ...(origin ? { origin } : {}) });
    },
    /** Traces one record at once; `gap` takes its open question along. */
    trace: (question: string, gap?: string, origin?: Origin) => {
      if (!busy) run.mutate({ question, ...(gap ? { gap } : {}), ...(origin ? { origin } : {}) });
    },
    /** Runs the same check once more, with the window of an Agent Discovery run kept. */
    repeat: (same: Repeat & { origin?: Origin }) => {
      if (!busy) run.mutate(same);
    },
    busy: busy ? (run.variables?.question ?? null) : null,
    problem: run.data && !run.data.ok ? PROBLEM[run.data.problem] : run.isError ? PROBLEM.backend_unavailable : null,
  };
}

export type StartSearch = ReturnType<typeof useStartSearch>;
