import { useQuery } from "@tanstack/react-query";
import { Link, useRouter, useRouterState } from "@tanstack/react-router";
import { LoaderCircle } from "lucide-react";
import { useEffect } from "react";

import { isActive } from "@/lib/sil.labels";
import { listRuns } from "@/lib/sil.engine";
import { useRemembered } from "@/lib/sil.remember";
import { useTrace } from "@/lib/sil.trace.store";

const PAGES = ["/", "/nuggets", "/feed", "/trace", "/inquiry", "/agent-trace", "/results", "/yours", "/remember", "/archive", "/how-it-works"] as const;

/** Keeps the phone awake while something runs. A locked phone pauses the page, and with it the work. */
function useAwake(busy: boolean) {
  useEffect(() => {
    if (!busy || !("wakeLock" in navigator)) return;
    let lock: WakeLockSentinel | null = null;
    let done = false;
    const ask = () => {
      if (document.visibilityState !== "visible") return;
      navigator.wakeLock.request("screen").then((given) => { if (done) void given.release(); else lock = given; }).catch(() => undefined);
    };
    ask();
    document.addEventListener("visibilitychange", ask);
    return () => {
      done = true;
      document.removeEventListener("visibilitychange", ask);
      void lock?.release();
    };
  }, [busy]);
}

/** A short status under the menu, on every page: what is running and where to see it. Opening another page does not stop it. */
export function RunStrip() {
  const router = useRouter();
  const path = useRouterState({ select: (state) => state.location.pathname });
  const item = useRouterState({ select: (state) => state.location.search.item });
  const trace = useTrace();
  const runs = useQuery({ queryKey: ["runs"], queryFn: () => listRuns(), staleTime: 2000,
    refetchInterval: (query) => (query.state.data?.ok && query.state.data.data.runs.some(isActive) ? 2000 : 5000) });
  const run = runs.data?.ok ? runs.data.data.runs.find(isActive) : undefined;
  const busy = Boolean(run) || trace.note !== null;
  // A search that the app started by itself is not something to hold a visitor back for.
  const { auto } = useRemembered();
  const theirs = trace.note !== null || (run !== undefined && run.id !== auto);
  useAwake(busy);
  // The other pages are fetched early. After a new version is published an open tab can no longer fetch the old ones;
  // it would then load itself again and lose the work.
  useEffect(() => {
    const timer = window.setTimeout(() => { for (const to of PAGES) void router.preloadRoute({ to }).catch(() => undefined); }, 1500);
    return () => window.clearTimeout(timer);
  }, [router]);
  useEffect(() => {
    if (!theirs) return;
    const warn = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [theirs]);

  const inquiry = run?.scope.mode === "inquiry";
  // A check of one fix has a page of its own, and a follow-up shows where it began.
  const nuggets = run?.scope.mode === "nuggets" && run.scope.identifiers.length === 0;
  const back = run?.origin;
  const home = run ? (nuggets ? "/nuggets" : inquiry ? "/inquiry" : `/result/${run.id}`) : "/agent-trace";
  if (!busy || path === home || (back && item === back.item)) return null;
  const text = run ? `${nuggets ? "Nuggets" : inquiry ? "Discovery" : "Signal Trace"} is running. ${run.live?.now ?? run.phase_label}` : `Agent Trace is running. ${trace.note ?? ""}`;
  const link = "shrink-0 font-medium underline underline-offset-4";
  return (
    <div role="status" className="border-t bg-secondary">
      <div className="mx-auto flex min-h-10 max-w-[58.5rem] items-center gap-2.5 px-4 py-1.5 text-sm sm:px-5">
        <LoaderCircle className="size-4 shrink-0 animate-spin motion-reduce:animate-none" aria-hidden="true" />
        <span className="min-w-0 flex-1 break-words">{text}</span>
        {back ? <Link to="/result/$id" params={{ id: back.run }} search={{ item: back.item }} className={link}>Open</Link> : !run ? <Link to="/agent-trace" className={link}>Open</Link> : nuggets ? <Link to="/nuggets" className={link}>Open</Link> : inquiry ? <Link to="/inquiry" className={link}>Open</Link> : <Link to="/result/$id" params={{ id: run.id }} className={link}>Open</Link>}
      </div>
    </div>
  );
}
