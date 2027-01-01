import * as Menu from "@radix-ui/react-dialog";
import { Link, useRouterState } from "@tanstack/react-router";
import { ArrowUpRight, X } from "lucide-react";

import { DOSSIER } from "@/data/dossier";

/** What stands behind the app. The functions and what belongs to the visitor are in the bar. */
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
            <Menu.Title className="text-xl font-semibold"><Menu.Close asChild><Link to="/">Project SIL<span className="sr-only">, home</span></Link></Menu.Close></Menu.Title>
            <Menu.Close type="button" className="sil-menu-button" aria-label="Close menu"><X size={20} strokeWidth={1.5} aria-hidden="true" /></Menu.Close>
          </div>
          <nav aria-label="Background" className="sil-menu-group">
            <p className="sil-section-tag">Background</p>
            {([["/how-it-works", "How it works", "The method, the sources and the limits"], ["/archive", "Research cases", "Real cases of security information that got lost"]] as const).map(([to, label, detail]) => (
              <Menu.Close key={to} asChild><Link to={to} aria-current={path === to ? "page" : undefined} className="sil-menu-link"><span className="font-semibold">{label}</span><span className="text-sm text-muted-foreground">{detail}</span></Link></Menu.Close>
            ))}
            <a href={DOSSIER.pdf} target="_blank" rel="noopener noreferrer" className="sil-menu-link"><span className="flex items-center gap-2 font-semibold">Research dossier (PDF) <ArrowUpRight size={14} aria-hidden="true" /></span><span className="text-sm text-muted-foreground">Opens in a new window</span></a>
          </nav>
        </Menu.Content>
      </Menu.Portal>
    </Menu.Root>
  );
}
