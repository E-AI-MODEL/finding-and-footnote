import { Link } from "@tanstack/react-router";

import { FUNCTIONS } from "@/lib/sil.places";

/** Trace holds two functions. This line stands at the start of both, so the other one is always one tap away. */
export function TraceSwitch() {
  return (
    <nav aria-label="Trace" className="mx-auto mt-4 grid max-w-[56rem] grid-cols-2 divide-x divide-input overflow-hidden rounded-lg border border-input bg-card">
      {FUNCTIONS.filter((f) => f.group === "Trace").map((f) => <Link key={f.to} to={f.to} className="grid min-h-12 place-items-center px-2 text-sm font-medium hover:bg-accent" activeProps={{ className: "chosen", "aria-current": "page" }}>{f.label}</Link>)}
    </nav>
  );
}
