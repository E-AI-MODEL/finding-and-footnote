import { Link } from "@tanstack/react-router";
import { Archive, ListChecks, Menu, Search, Compass } from "lucide-react";

import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";

const ITEMS = [
  { to: "/", label: "Investigate", icon: Search },
  { to: "/inquiry", label: "Inquiry", icon: Compass },
  { to: "/results", label: "Recent investigations", icon: ListChecks },
  { to: "/archive", label: "Dossier archive", icon: Archive },
] as const;

/** The one menu of the app, in the top bar on every screen size. */
export function MainNav() {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        aria-label="Menu"
        className="press inline-flex h-9 cursor-pointer items-center gap-1.5 rounded-full border border-input bg-card px-2.5 text-[13px] font-medium hover:bg-accent sm:px-3"
      >
        <Menu className="size-4" aria-hidden="true" />
        <span className="hidden sm:inline">Menu</span>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="min-w-60 rounded-2xl p-1.5">
        {ITEMS.map(({ to, label, icon: Icon }) => (
          <DropdownMenuItem key={to} asChild className="h-11 rounded-xl px-3">
            <Link to={to}>
              <Icon aria-hidden="true" />
              {label}
            </Link>
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
