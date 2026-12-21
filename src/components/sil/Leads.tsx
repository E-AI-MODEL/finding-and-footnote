import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";

import { startRun } from "@/lib/sil.engine";
import { PROBLEM } from "@/lib/sil.labels";

type StartInput = { question: string; parentId?: string };

/** Starts a search from anywhere in a result and opens it. */
export function useStartSearch() {
  const navigate = useNavigate();
  const client = useQueryClient();
  const run = useMutation({
    mutationFn: ({ question, parentId }: StartInput) => startRun({ data: parentId ? { question, parentId } : { question } }),
    onSuccess: async (reply) => {
      if (!reply.ok) return;
      void client.invalidateQueries({ queryKey: ["runs"] });
      await navigate({ to: "/onderzoek/$id", params: { id: reply.data.id } });
    },
  });
  const busy = run.isPending || Boolean(run.data?.ok);
  return {
    start: (question: string, parentId?: string) => {
      if (!busy) run.mutate(parentId ? { question, parentId } : { question });
    },
    busy: busy ? (run.variables?.question ?? null) : null,
    problem: run.data && !run.data.ok ? PROBLEM[run.data.problem] : run.isError ? PROBLEM.backend_unavailable : null,
  };
}

export type StartSearch = ReturnType<typeof useStartSearch>;
