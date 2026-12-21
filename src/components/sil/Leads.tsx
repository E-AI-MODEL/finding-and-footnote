import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { ArrowRight, LoaderCircle } from "lucide-react";

import { startRun } from "@/lib/sil.engine";
import { PROBLEM } from "@/lib/sil.labels";

/** Starts a search from anywhere in a result and opens it. */
export function useStartSearch() {
  const navigate = useNavigate();
  const client = useQueryClient();
  const run = useMutation({
    mutationFn: (question: string) => startRun({ data: { question } }),
    onSuccess: async (reply) => {
      if (!reply.ok) return;
      void client.invalidateQueries({ queryKey: ["runs"] });
      await navigate({ to: "/onderzoek/$id", params: { id: reply.data.id } });
    },
  });
  const busy = run.isPending || Boolean(run.data?.ok);
  return {
    start: (question: string) => {
      if (!busy) run.mutate(question);
    },
    busy: busy ? (run.variables ?? null) : null,
    problem: run.data && !run.data.ok ? PROBLEM[run.data.problem] : run.isError ? PROBLEM.backend_unavailable : null,
  };
}

export type StartSearch = ReturnType<typeof useStartSearch>;

/** What you can look into next: each line starts a search straight away. */
export function Leads({ leads, search }: { leads: { label: string; query: string }[]; search: StartSearch }) {
  if (leads.length === 0) return null;
  return (
    <section aria-labelledby="verder" className="mt-8 max-w-3xl">
      <h2 id="verder" className="font-serif text-xl font-semibold">
        Verder zoeken
      </h2>
      <p className="mt-1 text-sm text-muted-foreground">Tik op een regel om meteen te zoeken.</p>
      <ul className="mt-3 grid gap-2">
        {leads.map((lead) => (
          <li key={lead.query}>
            <button
              type="button"
              disabled={search.busy !== null}
              onClick={() => search.start(lead.query)}
              className="press glass-surface grid min-h-12 w-full cursor-pointer grid-cols-[minmax(0,1fr)_auto] items-center gap-3 rounded-2xl border px-4 py-2.5 text-left text-[15px] font-medium hover:bg-accent/50 disabled:cursor-not-allowed disabled:opacity-60"
            >
              <span>{lead.label}</span>
              {search.busy === lead.query ? (
                <LoaderCircle className="size-4 animate-spin" aria-hidden="true" />
              ) : (
                <ArrowRight className="size-4 text-muted-foreground" aria-hidden="true" />
              )}
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}

/** What the research could not answer, in its own questions. Where a narrower search exists, one tap starts it. */
export function OpenQuestions({ questions, search }: { questions: { text: string; query: string | null }[]; search: StartSearch }) {
  if (questions.length === 0) return null;
  return (
    <section aria-labelledby="open" className="mt-8 max-w-3xl">
      <h2 id="open" className="font-serif text-xl font-semibold">
        Vragen die nog openstaan
      </h2>
      <p className="mt-1 text-sm text-muted-foreground">Dit kwam uit het zoeken naar voren, maar de bronnen geven er geen antwoord op.</p>
      <ul className="mt-3 grid gap-2">
        {questions.map((question) => (
          <li key={question.text} className="rounded-2xl border bg-card px-4 py-3 text-[15px] leading-relaxed">
            <p>{question.text}</p>
            {question.query !== null && (
              <button
                type="button"
                disabled={search.busy !== null}
                onClick={() => {
                  if (question.query !== null) search.start(question.query);
                }}
                className="press mt-2 inline-flex h-10 cursor-pointer items-center gap-2 rounded-full border border-input bg-card px-4 text-sm font-medium hover:bg-accent disabled:cursor-not-allowed disabled:opacity-60"
              >
                Zoek verder op {question.query}
                {search.busy === question.query ? (
                  <LoaderCircle className="size-4 animate-spin" aria-hidden="true" />
                ) : (
                  <ArrowRight className="size-4 text-muted-foreground" aria-hidden="true" />
                )}
              </button>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}
