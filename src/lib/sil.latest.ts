// The newest news on this device, for the page Nuggets and the home page.
import { useQuery } from "@tanstack/react-query";

import { getRunResult, listRuns } from "./sil.engine";
import { isActive } from "./sil.labels";
import type { Finding, RunStatus } from "./sil.schema";

export const useRuns = () => {
  const runs = useQuery({ queryKey: ["runs"], queryFn: () => listRuns(), refetchInterval: (query) => (query.state.data?.ok && query.state.data.data.runs.some(isActive) ? 1000 : 5000) });
  return runs.data?.ok ? runs.data.data.runs : [];
};

export const lastNews = (runs: RunStatus[]) => runs.find((r) => r.scope.mode === "nuggets" && r.scope.identifiers.length === 0 && !isActive(r) && (r.final_available || r.partial_available));

export function useResult(run: RunStatus | undefined): Finding | null {
  const ready = Boolean(run && (run.final_available || run.partial_available));
  const result = useQuery({
    queryKey: ["run", run?.id, "news", run?.updated_at], enabled: ready,
    queryFn: () => getRunResult({ data: { id: run?.id ?? "" } }), placeholderData: (before) => before,
  });
  const finding = ready && result.data?.ok ? result.data.data.finding : null;
  return finding?.run_id === run?.id ? finding : null;
}
