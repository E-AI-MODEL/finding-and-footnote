import { Link, useRouterState } from "@tanstack/react-router";

import { useFeed } from "@/lib/sil.feed";
import { TABS } from "@/lib/sil.places";

const within = (path: string, place: string) => path === place || path.startsWith(`${place}/`);

/** The four places, always in reach: at the bottom of a phone, in the head on a computer. A deeper screen has its own bar there instead. */
export function TabBar() {
  const unread = useFeed().filter((item) => item.unread).length;
  const path = useRouterState({ select: (state) => state.location.pathname });
  const deeper = useRouterState({ select: (state) => state.location.search.item !== undefined || state.location.search.view !== undefined || state.location.search.ref !== undefined || state.location.search.proof !== undefined });
  return (
    <nav aria-label="Main" data-deeper={deeper || undefined} className="sil-tabbar">
      {TABS.map(({ to, label, holds }) => {
        const current = holds.some((held) => within(path, held));
        return <Link key={to} to={to} aria-current={current ? (path === to ? "page" : "location") : undefined}>{label}{to === "/yours" && unread > 0 && <span className="sr-only">, {unread} new</span>}{to === "/yours" && unread > 0 && <span aria-hidden="true" className="text-(--dossier-red)"> · {unread}</span>}</Link>;
      })}
    </nav>
  );
}
