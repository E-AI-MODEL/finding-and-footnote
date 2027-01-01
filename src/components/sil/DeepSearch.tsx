import { useMutation } from "@tanstack/react-query";
import { useServerFn } from "@tanstack/react-start";
import { ArrowRight, LoaderCircle } from "lucide-react";
import { toast } from "sonner";

import { deepSearchInput, type DeepSearchInput } from "@/lib/deep-search";
import { selectDeepLead } from "@/lib/deep-search.functions";
import { PROBLEM } from "@/lib/sil.labels";
import type { Finding, Origin } from "@/lib/sil.schema";
import { step } from "./ActionBar";
import type { StartSearch } from "./Leads";

export const DEEP_NOTE = "The next step looks into one open lead of this result. AI may pick the lead, never the answer.";
/** Null until the earlier searches are known, or when nothing is left: what is offered could be one that was already done. */
export const deepInput = (finding: Finding, explored: readonly string[] | undefined): DeepSearchInput | null => (explored ? deepSearchInput(finding, explored) : null);

/** The next step in a result that is already about this record. `origin` brings the outcome back to the item that it starts from. */
export function DeepSearch({ input, id, search, origin, disabled }: { input: DeepSearchInput; id: string; search: StartSearch; origin: Origin; disabled: boolean }) {
  const choose = useServerFn(selectDeepLead);
  const selection = useMutation({
    mutationFn: (sent: DeepSearchInput) => choose({ data: sent }),
    onSuccess: (selected) => search.start(selected.query, id, origin),
    onError: () => toast.error(PROBLEM.backend_unavailable),
  });
  const busy = selection.isPending || search.busy !== null;
  return (
    <button type="button" disabled={busy || disabled} onClick={() => selection.mutate(input)} className={step}>
      <span aria-live="polite">{selection.isPending ? "Choosing a lead…" : busy ? "Starting…" : "Look further"}</span>
      {busy ? <LoaderCircle className="size-4 animate-spin" aria-hidden="true" /> : <ArrowRight className="size-4" aria-hidden="true" />}
    </button>
  );
}
