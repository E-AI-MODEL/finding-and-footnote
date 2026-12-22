import { Link, useRouterState } from "@tanstack/react-router";

/** The one menu of the app: three workspaces, the same on every page and screen size. */
const PLACES = [
  { to: "/", label: "Signal Trace", holds: [] },
  { to: "/inquiry", label: "Agent Discovery", holds: ["/agent-trace"] },
  { to: "/results", label: "Evidence Vault", holds: ["/result", "/archive"] },
] as const;

function usePath(): string {
  return useRouterState({ select: (state) => state.location.pathname });
}

const within = (path: string, place: string) => path === place || path.startsWith(`${place}/`);

export function MainNav() {
  const path = usePath();
  return (
    <nav aria-label="Main" className="border-t border-border">
      <div className="mx-auto flex max-w-5xl justify-between gap-4 px-4 sm:justify-start sm:gap-9 sm:px-5">
        {PLACES.map(({ to, label, holds }) => {
          const current = to === "/" ? path === "/" : [to, ...holds].some((place) => within(path, place));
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

/** The two parts of Agent Discovery: what changed in public sources, and what happened to one policy decision. */
export function AgentNav() {
  const path = usePath();
  return (
    <nav aria-label="Agent Discovery" className="mb-5 flex gap-5 border-b">
      {([["/inquiry", "Discovery"], ["/agent-trace", "Agent Trace"]] as const).map(([to, label]) => (
        <Link key={to} to={to} aria-current={within(path, to) ? "page" : undefined} data-current={within(path, to)} className="vault-tab">
          {label}
        </Link>
      ))}
    </nav>
  );
}

/** What the Evidence Vault holds: the visitor's own results and the historical dossier. */
export function VaultNav() {
  const path = usePath();
  return (
    <nav aria-label="Evidence Vault" className="mb-6 flex gap-5 border-b">
      {([["/results", "Your results"], ["/archive", "Dossier archive"]] as const).map(([to, label]) => (
        <Link key={to} to={to} aria-current={within(path, to) ? "page" : undefined} data-current={within(path, to)} className="vault-tab">
          {label}
        </Link>
      ))}
    </nav>
  );
}
