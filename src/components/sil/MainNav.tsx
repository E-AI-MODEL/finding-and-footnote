import { Link, useRouterState } from "@tanstack/react-router";

/** The one menu of the app: three workspaces, the same on every page and screen size. A workspace with parts names them in a second row. */
const PLACES = [
  { to: "/", label: "Signal Trace", holds: [], parts: [] },
  { to: "/inquiry", label: "Agent Discovery", holds: ["/agent-trace"], parts: [["/inquiry", "Discovery"], ["/agent-trace", "Agent Trace"]] },
  { to: "/results", label: "Evidence Vault", holds: ["/result", "/archive"], parts: [["/results", "Your results"], ["/archive", "Dossier archive"]] },
] as const;

const within = (path: string, place: string) => path === place || path.startsWith(`${place}/`);
const row = "mx-auto flex max-w-5xl px-4 sm:px-5";

export function MainNav() {
  const path = useRouterState({ select: (state) => state.location.pathname });
  const place = PLACES.find(({ parts }) => parts.some(([to]) => within(path, to)));
  return (
    <>
      <nav aria-label="Main" className="border-t border-border">
        <div className={`${row} justify-between gap-4 sm:justify-start sm:gap-9`}>
          {PLACES.map(({ to, label, holds }) => {
            const current = to === "/" ? path === "/" : [to, ...holds].some((held) => within(path, held));
            return (
              <Link key={to} to={to} aria-current={within(path, to) ? "page" : undefined} data-current={current} className="mode-tab">
                {label}
              </Link>
            );
          })}
        </div>
      </nav>
      {place && (
        <nav aria-label={place.label} className="border-t border-border bg-secondary">
          <div className={`${row} h-12 items-center gap-2`}>
            {place.parts.map(([to, label]) => (
              <Link key={to} to={to} aria-current={within(path, to) ? "page" : undefined} data-current={within(path, to)} className="part-tab">
                {label}
              </Link>
            ))}
          </div>
        </nav>
      )}
    </>
  );
}
