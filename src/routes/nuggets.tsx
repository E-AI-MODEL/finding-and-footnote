import { createFileRoute, useRouterState } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { ArrowRight, FileDown } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { toast } from "sonner";
import { z } from "zod";

import { ActionBar } from "@/components/sil/ActionBar";
import { HoldButton } from "@/components/sil/controls";
import { PageHero, Panel } from "@/components/sil/PageHero";
import { ResultLayers } from "@/components/sil/ResultLayers";
import { Working } from "@/components/sil/Working";
import { allRead, takeIn } from "@/lib/sil.feed";
import { cancelRun, newsHistory, startRun } from "@/lib/sil.engine";
import { lastNews, useResult, useRuns } from "@/lib/sil.latest";
import { endedText, isActive, PROBLEM } from "@/lib/sil.labels";
import { findIdentifiers } from "@/lib/sil.format";
import { useReady } from "@/lib/sil.ready";
import { remember, remembered, useRemembered } from "@/lib/sil.remember";
import { deliverFile } from "@/lib/sil.actions";
import { newsExport, verifyAuditDigest } from "@/lib/sil.report";
import type { RunStatus } from "@/lib/sil.schema";
import { linkText } from "@/lib/sil.search";

const ABOUT = "What is being attacked right now, and which fixes were not enough. In plain words, ready to share.";

export const Route = createFileRoute("/nuggets")({
  validateSearch: z.object({ item: linkText, view: linkText, ref: linkText, proof: z.boolean().optional().catch(undefined) }),
  head: () => ({ meta: [{ title: "Nuggets | SIL Explorer" }, { name: "description", content: ABOUT }] }),
  component: Nuggets,
});

const cveIn = (text: string) => findIdentifiers(text).used.find((id) => id.startsWith("CVE-")) ?? null;
const oneOf = (run: RunStatus) => run.scope.identifiers[0] ?? null;

async function exportAll() {
  try {
    const findings = await newsHistory();
    if (findings.length === 0 || !(await Promise.all(findings.map(verifyAuditDigest))).every(Boolean)) throw new Error("Nothing verified to export");
    await deliverFile(new Blob([JSON.stringify(await newsExport(findings), null, 2)], { type: "application/json;charset=utf-8" }), "sil-explorer-nuggets-all-checks.json");
  } catch { toast.error("Export refused: a result could not be verified, or there is none"); }
}

function Nuggets() {
  const client = useQueryClient();
  const navigate = Route.useNavigate();
  const search = Route.useSearch();
  const hash = useRouterState({ select: (state) => state.location.hash });
  const ready = useReady();
  const [starting, setStarting] = useState(false);
  const [stopping, setStopping] = useState(false);
  const [typed, setTyped] = useState("");
  const all = useRuns();
  const busy = all.find(isActive);
  // A search that the app started by itself does not take the page away from somebody who is reading.
  const { auto } = useRemembered();
  const byItself = busy !== undefined && busy.id === auto;
  const running = busy?.scope.mode === "nuggets" && !oneOf(busy) && !byItself ? busy : undefined;
  const newsRun = lastNews(all);
  const newest = all.find((r) => r.scope.mode === "nuggets" && !oneOf(r) && !r.imported && !isActive(r));
  const interim = useResult(running);
  const news = useResult(newsRun);

  // Remember stood on this page before; old links still lead to it.
  useEffect(() => { if (hash === "remember") void navigate({ to: "/remember", replace: true }); }, [hash, navigate]);
  // What stands on this page has been seen: only what comes after it is new. The news of a search by itself is counted first (AutoNews).
  useEffect(() => {
    if (!news || news.run_id === auto) return;
    void takeIn(news, false);
    void allRead();
    if (remembered().unread !== null) remember({ unread: null });
  }, [news, auto]);

  async function start(cve: string | null) {
    setStarting(true);
    try {
      const reply = await startRun({ data: { question: "", nuggets: { cve } } });
      if (!reply.ok) toast.error(PROBLEM[reply.problem]);
      await client.invalidateQueries({ queryKey: ["runs"] });
      if (reply.ok) await (cve ? navigate({ to: "/result/$id", params: { id: reply.data.id } }) : navigate({ search: {}, replace: true }));
    } catch {
      toast.error(PROBLEM.backend_unavailable);
    } finally {
      setStarting(false);
    }
  }
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const cve = cveIn(typed);
    if (cve) void start(cve);
    else toast.error("Type a CVE number, such as CVE-2026-34197.");
  }
  async function stop(id: string) {
    setStopping(true);
    try { await cancelRun({ data: { id } }); await client.invalidateQueries({ queryKey: ["runs"] }); } catch { toast.error("Stopping failed"); } finally { setStopping(false); }
  }

  if (starting || running) {
    if (interim && running && (search.item || search.view)) return <ResultLayers finding={interim} id={running.id} search={search} name="Nuggets" />;
    return (
      <div>
        <Working title={interim ? "First news is in. Now following who took it over" : "Looking for news"} now={running?.live?.now ?? "Loading the research engine. The first time takes a little longer."}>
          {running && <div className="mt-3"><HoldButton label="Hold to stop" busyLabel="Stopping…" busy={stopping || running.cancel_requested} onConfirm={() => void stop(running.id)} /></div>}
        </Working>
        {interim && running && <ResultLayers finding={interim} id={running.id} search={search} name="Nuggets" />}
      </div>
    );
  }
  const blocked = Boolean(busy);
  const failed = newest && !newest.final_available ? endedText(newest) : null;
  const note = failed && <p role="alert" className="text-sm leading-relaxed">{failed.title}. {failed.text}</p>;
  if (news && newsRun && search.view !== "new") return (
    <ResultLayers finding={news} id={newsRun.id} search={search} name="Nuggets" fresh={{ label: "New", run: () => void navigate({ search: { view: "new" } }) }}
      more={[{ title: "Export all checks", icon: FileDown, hint: "Every finished check of Nuggets on this device (raw JSON).", run: () => void exportAll() }]}>{note}</ResultLayers>
  );
  return (
    <div>
      <PageHero title="Nuggets"><p>{ABOUT}</p></PageHero>
      <div className="page-panels">
        <Panel id="get-title" title="News of the last 3 days">
          <button type="button" disabled={blocked || !ready} onClick={() => void start(null)} className="press inline-flex min-h-14 w-full cursor-pointer items-center justify-center rounded-lg action px-5 text-base font-semibold disabled:opacity-65">Get the news <ArrowRight className="ml-2 size-5" strokeWidth={1.75} aria-hidden="true" /></button>
          <p className="mt-2 text-sm text-muted-foreground">The first news appears while it is still looking.</p>
          {blocked && <p role="status" className="mt-2 text-sm">{byItself ? "Looking for new news now, because you asked for that under Remember. You can keep reading." : "Another check is running. Wait until it is done, or stop it first."}</p>}
          {note}
        </Panel>
        <Panel id="one-title" title="Already patched something?">
          <form onSubmit={submit}>
            <label htmlFor="nuggets-cve" className="text-sm text-muted-foreground">Check whether that fix was enough.</label>
            <div className="sil-front-input mt-1.5 bg-card">
              <input id="nuggets-cve" value={typed} onChange={(event) => setTyped(event.target.value)} maxLength={60} autoComplete="off" autoCapitalize="characters" autoCorrect="off" spellCheck={false} enterKeyHint="search" placeholder="CVE-2026-34197" />
              <button type="submit" disabled={blocked || typed.trim().length < 9}>Check <ArrowRight size={15} aria-hidden="true" /></button>
            </div>
          </form>
        </Panel>
        {news && <ActionBar back={{}} label="Latest news" />}
      </div>
    </div>
  );
}
