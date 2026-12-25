import * as Menu from "@radix-ui/react-dialog";
import { Link, useRouterState } from "@tanstack/react-router";
import { ArrowUpRight, X } from "lucide-react";

import { DOSSIER } from "@/data/dossier";

const PLACES = [
  { to: "/nuggets", label: "Nuggets", detail: "Security news you may have missed", holds: [] },
  { to: "/trace", label: "Signal Trace", detail: "Follow a vulnerability across sources", holds: [] },
  { to: "/inquiry", label: "Discovery", detail: "Find changes worth checking", holds: [] },
  { to: "/agent-trace", label: "Agent Trace", detail: "Compare stated rules and recorded activity", holds: [] },
  { to: "/results", label: "Saved results", detail: "Open or import a report", holds: ["/result"] },
] as const;

const within = (path: string, place: string) => path === place || path.startsWith(`${place}/`);

export function MainNav() {
  const path = useRouterState({ select: (state) => state.location.pathname });
  return (
    <Menu.Root key={path}>
      <Menu.Trigger type="button" className="sil-menu-button" aria-label="Open menu">
        <span className="sil-menu-lines" aria-hidden="true"><i /><i /><i /></span>
      </Menu.Trigger>
      <Menu.Portal>
        <Menu.Overlay className="sil-menu-overlay" />
        <Menu.Content className="sil-menu-drawer" aria-describedby={undefined}>
          <div className="sil-menu-head">
            <Menu.Title className="text-xl font-semibold">Project SIL</Menu.Title>
            <Menu.Close type="button" className="sil-menu-button" aria-label="Close menu">
              <X size={20} strokeWidth={1.5} aria-hidden="true" />
            </Menu.Close>
          </div>
          <nav aria-label="Main">
            {PLACES.map(({ to, label, detail, holds }) => {
              const current = [to, ...holds].some((held) => within(path, held));
              return (
                <Menu.Close key={to} asChild>
                  <Link to={to} aria-current={current ? (path === to ? "page" : "location") : undefined} className="sil-menu-link">
                    <span className="font-semibold">{label}</span>
                    <span className="text-sm text-muted-foreground">{detail}</span>
                  </Link>
                </Menu.Close>
              );
            })}
            <div className="sil-menu-research">
              <Menu.Close asChild><Link to="/archive" className="sil-menu-link">Research cases</Link></Menu.Close>
              <a href={DOSSIER.pdf} target="_blank" rel="noopener noreferrer" className="sil-menu-link">
                <span className="flex items-center gap-2">Research dossier (PDF) <ArrowUpRight size={14} aria-hidden="true" /></span>
              </a>
              <Menu.Close asChild><Link to="/how-it-works" className="sil-menu-link">How it works</Link></Menu.Close>
            </div>
          </nav>
        </Menu.Content>
      </Menu.Portal>
    </Menu.Root>
  );
}
