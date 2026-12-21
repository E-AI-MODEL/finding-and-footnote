import { useMutation } from "@tanstack/react-query";
import { useServerFn } from "@tanstack/react-start";
import { LoaderCircle, Search } from "lucide-react";

import { deepSearchInput, type DeepSearchInput } from "@/lib/deep-search";
import { selectDeepLead } from "@/lib/deep-search.functions";
import { PROBLEM } from "@/lib/sil.labels";
import type { Finding } from "@/lib/sil.schema";
import type { StartSearch } from "./Leads";

export function DeepSearch({ finding, id, search }: { finding: Finding; id: string; search: StartSearch }) {
  const choose = useServerFn(selectDeepLead);
  const selection = useMutation({
    mutationFn: (input: DeepSearchInput) => choose({ data: input }),
    onSuccess: (selected) => search.start(selected.query, id),
  });
  const input = deepSearchInput(finding);
  if (!input) return null;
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
        Zoek dieper
      </button>
      {problem && (
        <p role="alert" className="mt-3 max-w-md text-sm leading-relaxed text-muted-foreground">
          {problem}
        </p>
      )}
    </div>
  );
}
