import { House, Compass, Gem, Route, Bookmark } from "lucide-react";
import { Link, useRouterState } from "@tanstack/react-router";

import { useRuns } from "@/lib/sil.latest";
import { isActive } from "@/lib/sil.labels";
import { useFeed } from "@/lib/sil.feed";
import { TABS } from "@/lib/sil.places";

const within = (path: string, place: string) => path === place || path.startsWith(`${place}/`);

/** The five places, always in reach: at the bottom of a phone, in the head on a computer. A deeper screen has its own bar there instead. */
export function TabBar() {
  const active = useRuns().find(isActive);
  const unread = useFeed().filter((item) => item.unread).length;
  const path = useRouterState({ select: (state) => state.location.pathname });
  const deeper = useRouterState({
    select: (state) =>
      state.location.search.item !== undefined ||
      state.location.search.view !== undefined ||
      state.location.search.ref !== undefined ||
      state.location.search.proof !== undefined,
  });
  return (
    <>
      {active &&
        !deeper &&
        !path.startsWith("/result/") &&
        path !== "/inquiry" &&
        path !== "/nuggets" && (
          <Link className="sil-running" to="/result/$id" params={{ id: active.id }}>
            Running · {active.scope.mode}{" "}
            {active.progress.round > 0 && " · Round " + active.progress.round} →
          </Link>
        )}
      <nav aria-label="Main" data-deeper={deeper || undefined} className="sil-tabbar">
        {TABS.map(({ to, label, holds }) => {
          const Icon = {
            Home: House,
            Discovery: Compass,
            Nuggets: Gem,
            Trace: Route,
            Yours: Bookmark,
          }[label];
          const current = holds.some((held) => within(path, held));
          return (
            <Link
              key={to}
              to={to}
              aria-current={current ? (path === to ? "page" : "location") : undefined}
            >
              <Icon size={19} aria-hidden="true" />
              <span>
                {label}
                {to === "/yours" && unread > 0 && <span className="sr-only">, {unread} new</span>}
                {to === "/yours" && unread > 0 && (
                  <span aria-hidden="true" className="text-(--dossier-red)">
                    {" "}
                    · {unread}
                  </span>
                )}
              </span>
            </Link>
          );
        })}
      </nav>
    </>
  );
}
