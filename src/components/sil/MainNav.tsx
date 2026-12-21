import { Link, useRouterState } from "@tanstack/react-router";
import { Archive, ListChecks, Search } from "lucide-react";

import { GlideBar } from "./controls";

const ITEMS = [
  { to: "/", label: "Nieuwe vraag", icon: Search },
  { to: "/onderzoeken", label: "Onderzoeken", icon: ListChecks },
  { to: "/eerder-onderzoek", label: "Eerder onderzoek", icon: Archive },
] as const;

function section(pathname: string): string {
  if (pathname.startsWith("/onderzoek")) return "/onderzoeken";
  if (pathname.startsWith("/eerder-onderzoek")) return "/eerder-onderzoek";
  return "/";
}

/** One navigation: a floating bar within thumb reach on a phone, part of the header on wider screens. */
export function MainNav() {
  const current = useRouterState({ select: (state) => section(state.location.pathname) });
  return (
    <nav
      aria-label="Hoofdnavigatie"
      className="fixed inset-x-3 bottom-[max(0.75rem,env(safe-area-inset-bottom))] z-40 mx-auto max-w-md sm:static sm:mx-0 sm:max-w-none"
    >
      <GlideBar
        activeKey={current}
        className="grid grid-cols-3 rounded-full border bg-secondary/90 p-1 shadow-lg backdrop-blur-md sm:flex sm:bg-secondary sm:shadow-none"
      >
        {ITEMS.map(({ to, label, icon: Icon }) => {
          const active = current === to;
          return (
            <Link
              key={to}
              to={to}
              data-glide={active ? "on" : "off"}
              aria-current={active ? "page" : undefined}
              className={`press flex h-12 flex-col items-center justify-center gap-0.5 rounded-full px-3 text-[11px] leading-none sm:h-9 sm:flex-row sm:gap-1.5 sm:px-4 sm:text-[13px] ${active ? "font-semibold" : "text-muted-foreground hover:text-foreground"}`}
            >
              <Icon className="size-4.5 sm:size-4" strokeWidth={active ? 2.4 : 1.8} aria-hidden="true" />
              {label}
            </Link>
          );
        })}
      </GlideBar>
    </nav>
  );
}
