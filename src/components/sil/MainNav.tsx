import { Link, useRouterState } from "@tanstack/react-router";

/** The one menu of the app: four workspaces in one row, the same on every page and screen size. */
const PLACES = [
  { to: "/", label: "Signal Trace", holds: [] },
  { to: "/inquiry", label: "Discovery", holds: [] },
  { to: "/agent-trace", label: "Agent Trace", holds: [] },
  { to: "/results", label: "Vault", holds: ["/result", "/archive"] },
] as const;

const within = (path: string, place: string) => path === place || path.startsWith(`${place}/`);

export function MainNav() {
  const path = useRouterState({ select: (state) => state.location.pathname });
  return (
    <nav aria-label="Main">
      <div className="mx-auto flex max-w-[58.5rem] justify-between gap-3 px-4 sm:justify-start sm:gap-8 sm:px-5">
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
  );
}
