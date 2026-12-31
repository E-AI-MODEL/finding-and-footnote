import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { ArrowRight } from "lucide-react";
import type { FormEvent } from "react";

import { startRun } from "@/lib/sil.engine";
import { dossierCode } from "@/lib/sil.format";
import { PROBLEM } from "@/lib/sil.labels";

export function HomeTraceSearch({ query, setQuery }: { query: string; setQuery: (text: string) => void }) {
  const navigate = useNavigate();
  const client = useQueryClient();
  const run = useMutation({
    mutationFn: (question: string) => startRun({ data: { question } }),
    onSuccess: async (reply) => {
      if (!reply.ok) return;
      void client.invalidateQueries({ queryKey: ["runs"] });
      await navigate({ to: "/result/$id", params: { id: reply.data.id } });
    },
  });
  const busy = run.isPending || Boolean(run.data?.ok);
  const error = run.data && !run.data.ok ? PROBLEM[run.data.problem] : run.isError ? PROBLEM.backend_unavailable : null;

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const text = query.trim();
    if (busy || text.length < 2) return;
    const caseCode = dossierCode(text);
    if (caseCode) {
      void navigate({ to: "/archive", search: { case: caseCode } });
      return;
    }
    run.mutate(text);
  }

  return (
    <form onSubmit={submit} role="search" aria-label="Look up a product or vulnerability" className="sil-front-search">
      <label htmlFor="sil-home-query" className="sr-only">Product name or CVE number</label>
      <div className="sil-front-input">
        <input id="sil-home-query" name="query" type="text" inputMode="search" maxLength={600}
          autoComplete="off" autoCapitalize="off" autoCorrect="off" spellCheck={false} enterKeyHint="search"
          placeholder="Product name or CVE number" value={query} onChange={(event) => setQuery(event.target.value)} />
        <button type="submit" disabled={busy || query.trim().length < 2}>Look up <ArrowRight size={15} aria-hidden="true" /></button>
      </div>
      {busy && <p role="status" className="mt-1 text-xs text-muted-foreground">Opening your check…</p>}
      {error && <p role="alert" className="mt-1 text-sm text-muted-foreground">{error}</p>}
    </form>
  );
}
