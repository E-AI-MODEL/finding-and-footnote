import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { Link, useRouterState } from "@tanstack/react-router";
import { BellRing } from "lucide-react";
import { useEffect } from "react";

import { takeIn } from "@/lib/sil.feed";
import { getRunResult, listRuns, startRun } from "@/lib/sil.engine";
import { isActive } from "@/lib/sil.labels";
import { useRuns } from "@/lib/sil.latest";
import { notify } from "@/lib/sil.notify";
import { matchesIn } from "@/lib/sil.mine";
import { isDue, messageFor, remember, remembered, unreadText, useRemembered } from "@/lib/sil.remember";
import type { RunStatus } from "@/lib/sil.schema";

const FIRST_MS = 4000;       // the page itself goes first
const LOOK_MS = 60_000;

const isNews = (run: RunStatus) => run.scope.mode === "nuggets" && run.scope.identifiers.length === 0 && !run.imported;

/** Starts one search when it is time and nothing else runs. A search that failed is tried again after an hour. */
async function look(client: QueryClient) {
  if (remembered().every === 0) return;
  const reply = await listRuns();
  if (!reply.ok || reply.data.runs.some(isActive)) return;
  const last = reply.data.runs.find((run) => isNews(run) && run.final_available);
  const now = Date.now();
  if (!isDue(remembered(), last ? Date.parse(last.created_at) : null, now)) return;
  remember({ tried: now });      // before the search starts, so that another tab does not start one too
  const started = await startRun({ data: { question: "", nuggets: { cve: null } } });
  if (!started.ok) return;
  remember({ auto: started.data.id });
  await client.invalidateQueries({ queryKey: ["runs"] });
}

/** Holds the news of that search against what this device had seen, and says so once. `auto` stays set until then: the page Nuggets waits for it. */
async function read(id: string) {
  const reply = await getRunResult({ data: { id } });
  const kept = remembered();
  if (kept.auto !== id) return;
  const finding = reply.ok ? reply.data.finding : null;
  const settled = finding ? await takeIn(finding, true) : null;
  if (!settled || settled.fresh.length + settled.gold.length === 0) {
    remember({ auto: null });
    return;
  }
  const { fresh, first, gold } = settled;
  const mine = fresh.filter((n) => matchesIn(n, kept).length > 0).length;
  remember({ auto: null, unread: { total: fresh.length + gold.length, mine, first } });
  const message = kept.notify ? messageFor(fresh, kept, first, gold) : null;
  if (message) await notify(message);
}

/** Looks for news by itself when the visitor asked for that, and shows one line under the menu when there is something new. */
export function AutoNews() {
  const client = useQueryClient();
  const path = useRouterState({ select: (state) => state.location.pathname });
  const { every, auto, unread } = useRemembered();
  const runs = useRuns();
  const done = auto !== null && runs.some((run) => run.id === auto && !isActive(run));

  useEffect(() => {
    if (every === 0) return;
    const go = () => void look(client).catch((error: unknown) => console.error("News could not be looked for", error));
    const first = window.setTimeout(go, FIRST_MS);
    const timer = window.setInterval(go, LOOK_MS);
    return () => { window.clearTimeout(first); window.clearInterval(timer); };
  }, [client, every]);
  useEffect(() => {
    if (done && auto !== null) void read(auto).catch((error: unknown) => console.error("New news could not be shown", error));
  }, [done, auto]);

  if (!unread || path === "/feed" || path === "/nuggets") return null;
  return (
    <div role="status" className="border-t bg-secondary">
      <div className="mx-auto flex min-h-10 max-w-[58.5rem] items-center gap-2.5 px-4 py-1.5 text-sm sm:px-5">
        <BellRing className="size-4 shrink-0 text-brand" aria-hidden="true" />
        <span className="min-w-0 flex-1 break-words">{unreadText(unread)}</span>
        <Link to="/feed" className="shrink-0 font-medium underline underline-offset-4">Open</Link>
      </div>
    </div>
  );
}
