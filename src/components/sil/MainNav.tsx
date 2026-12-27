import * as Menu from "@radix-ui/react-dialog";
import { Link, useRouterState } from "@tanstack/react-router";
import { ArrowUpRight, X } from "lucide-react";

import { DOSSIER } from "@/data/dossier";
import { useFeed } from "@/lib/sil.feed";
import { FEED, FUNCTIONS, GROUPS, SAVED } from "@/lib/sil.places";

const PLACES = [...FUNCTIONS.map((f) => ({ ...f, holds: [] as string[] })), { ...FEED, holds: [] as string[] }, { ...SAVED, holds: ["/result"] }];

const within = (path: string, place: string) => path === place || path.startsWith(`${place}/`);

export function MainNav() {
  const unread = useFeed().filter((item) => item.unread).length;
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
            <Menu.Close type="button" className="sil-menu-button" aria-label="Close menu">
              <X size={20} strokeWidth={1.5} aria-hidden="true" />
            </Menu.Close>
          </div>
          <nav aria-label="Main">
            {GROUPS.map((group) => (
              <section key={group} className="sil-menu-group" aria-label={group}>
                <p className="sil-section-tag">{group}</p>
                {group === "Yours" && (
                  <Menu.Close asChild>
                    <Link to="/nuggets" hash="remember" className="sil-menu-link">
                      <span className="font-semibold">Remember</span>
                      <span className="text-sm text-muted-foreground">Your software first, and when to look</span>
                    </Link>
                  </Menu.Close>
                )}
                {PLACES.filter((p) => p.group === group).map(({ to, label, detail, holds }) => {
                  const current = [to, ...holds].some((held) => within(path, held));
                  return (
                    <Menu.Close key={to} asChild>
                      <Link to={to} aria-current={current ? (path === to ? "page" : "location") : undefined} className="sil-menu-link">
                        <span className="font-semibold">{label}{to === FEED.to && unread > 0 && <span className="text-brand"> · {unread} new</span>}</span>
                        <span className="text-sm text-muted-foreground">{detail}</span>
                      </Link>
                    </Menu.Close>
                  );
                })}
              </section>
            ))}
            <section className="sil-menu-group" aria-label="Background">
              <p className="sil-section-tag">Background</p>
              <Menu.Close asChild><Link to="/archive" className="sil-menu-link">Research cases</Link></Menu.Close>
              <a href={DOSSIER.pdf} target="_blank" rel="noopener noreferrer" className="sil-menu-link">
                <span className="flex items-center gap-2">Research dossier (PDF) <ArrowUpRight size={14} aria-hidden="true" /></span>
              </a>
              <Menu.Close asChild><Link to="/how-it-works" className="sil-menu-link">How it works</Link></Menu.Close>
            </section>
          </nav>
        </Menu.Content>
      </Menu.Portal>
    </Menu.Root>
  );
}
