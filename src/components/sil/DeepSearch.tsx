import { useMutation } from "@tanstack/react-query";
import { useServerFn } from "@tanstack/react-start";
import { LoaderCircle, Search } from "lucide-react";

import { deepSearchInput, type DeepSearchInput } from "@/lib/deep-search";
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
    return <p className="flex min-h-12 max-w-md items-center text-sm leading-relaxed text-muted-foreground">Alle vervolgstappen van dit resultaat zijn al bekeken.</p>;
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
        className="press inline-flex h-12 w-full cursor-pointer items-center justify-center gap-2 rounded-full border border-input bg-card px-6 font-medium hover:bg-accent disabled:cursor-not-allowed disabled:opacity-60 sm:w-auto"
      >
        {busy ? <LoaderCircle className="size-4 animate-spin" aria-hidden="true" /> : <Search className="size-4" aria-hidden="true" />}
        <span aria-live="polite">{selection.isPending ? "Vervolgstap kiezen…" : starting ? "Zoekopdracht starten…" : "Zoek dieper"}</span>
      </button>
      {problem && (
        <p role="alert" className="mt-3 max-w-md text-sm leading-relaxed text-muted-foreground">
          {problem}
        </p>
      )}
    </div>
  );
}
