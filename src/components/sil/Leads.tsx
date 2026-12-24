import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";

import { startRun } from "@/lib/sil.engine";
import type { Repeat } from "@/lib/sil.format";
import { PROBLEM } from "@/lib/sil.labels";

type StartInput = Repeat & { parentId?: string; gap?: string };

/** Starts a search from anywhere in a result and opens it. */
export function useStartSearch() {
  const navigate = useNavigate();
  const client = useQueryClient();
  const run = useMutation({
    mutationFn: (data: StartInput) => startRun({ data }),
    onSuccess: async (reply) => {
      if (!reply.ok) return;
      void client.invalidateQueries({ queryKey: ["runs"] });
      await navigate({ to: "/result/$id", params: { id: reply.data.id } });
    },
  });
  const busy = run.isPending || Boolean(run.data?.ok);
  return {
    start: (question: string, parentId?: string) => {
      if (!busy) run.mutate(parentId ? { question, parentId } : { question });
    },
    /** Traces one record at once; `gap` takes its open question along. */
    trace: (question: string, gap?: string) => {
      if (!busy) run.mutate(gap ? { question, gap } : { question });
    },
    /** Runs the same check once more, with the window of an Agent Discovery run kept. */
    repeat: (same: Repeat) => {
      if (!busy) run.mutate(same);
    },
    busy: busy ? (run.variables?.question ?? null) : null,
    problem: run.data && !run.data.ok ? PROBLEM[run.data.problem] : run.isError ? PROBLEM.backend_unavailable : null,
  };
}

export type StartSearch = ReturnType<typeof useStartSearch>;
