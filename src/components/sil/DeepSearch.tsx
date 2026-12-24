import { useMutation } from "@tanstack/react-query";
import { useServerFn } from "@tanstack/react-start";
import { LoaderCircle } from "lucide-react";

import { deepSearchInput, deepSearchLimitReached, type DeepSearchInput } from "@/lib/deep-search";
import { selectDeepLead } from "@/lib/deep-search.functions";
import { PROBLEM } from "@/lib/sil.labels";
import type { Finding } from "@/lib/sil.schema";
import type { StartSearch } from "./Leads";

type Props = { finding: Finding; id: string; search: StartSearch; explored: readonly string[] | undefined };

export function DeepSearch({ finding, id, search, explored }: Props) {
  const choose = useServerFn(selectDeepLead);
  const selection = useMutation({
    mutationFn: (input: DeepSearchInput) => choose({ data: input }),
    onSuccess: (selected) => search.start(selected.query, id),
  });
  // Until the earlier searches are known, nothing is offered: it could be one that was already done.
  if (!explored) return null;
  const input = deepSearchInput(finding, explored);
  if (!input) {
    if (!deepSearchInput(finding)) return null;
    return <p className="flex max-w-md items-center text-sm leading-relaxed text-muted-foreground">{deepSearchLimitReached(finding, explored) ? "Follow-up limit reached for this search chain." : "Every follow-up of this result has already been checked."}</p>;
  }
  const starting = selection.isSuccess && search.busy !== null;
  const busy = selection.isPending || search.busy !== null;
  const problem = selection.isError ? PROBLEM.backend_unavailable : search.problem;
  return (
    <div>
      <button
        type="button"
        disabled={busy}
        onClick={() => selection.mutate(input)}
        className="press inline-flex h-11 cursor-pointer items-center justify-center gap-2 rounded-lg bg-primary px-4 text-sm font-medium text-primary-foreground hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-60"
      >
        {busy ? <LoaderCircle className="size-4 animate-spin" aria-hidden="true" /> : null}
        <span aria-live="polite">{selection.isPending ? "Choosing a follow-up…" : starting ? "Starting the check…" : "Look further (Deep search)"}</span>
      </button>
      <p className="mt-1.5 text-sm text-muted-foreground">Follows up one open question of this result and shows what is new. An AI model may choose which one; it does not write the answer.</p>
      {problem && (
        <p role="alert" className="mt-3 max-w-md text-sm leading-relaxed text-muted-foreground">
          {problem}
        </p>
      )}
    </div>
  );
}
