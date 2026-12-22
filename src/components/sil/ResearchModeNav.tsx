import { Link } from "@tanstack/react-router";
import { Compass, Search } from "lucide-react";

export function ResearchModeNav({ mode }: { mode: "investigate" | "inquiry" }) {
  const item = "flex min-w-0 flex-1 items-center gap-2 rounded-xl px-3 py-2.5 text-sm font-medium transition-colors sm:px-4";
  const active = "bg-brand text-brand-foreground shadow-sm";
  const inactive = "text-muted-foreground hover:bg-accent hover:text-foreground";
  return (
    <nav aria-label="Research modes" className="mb-7 flex w-full max-w-sm gap-1 rounded-2xl border bg-card p-1">
      <Link to="/" aria-current={mode === "investigate" ? "page" : undefined} className={`${item} ${mode === "investigate" ? active : inactive}`}>
        <Search className="size-4 shrink-0" aria-hidden="true" />
        Investigate
      </Link>
      <Link to="/inquiry" aria-current={mode === "inquiry" ? "page" : undefined} className={`${item} ${mode === "inquiry" ? active : inactive}`}>
        <Compass className="size-4 shrink-0" aria-hidden="true" />
        Inquiry
      </Link>
    </nav>
  );
}
