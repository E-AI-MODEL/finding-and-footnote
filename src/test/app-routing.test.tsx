import { QueryClient } from "@tanstack/react-query";
import { createMemoryHistory, createRouter, rootRouteId } from "@tanstack/react-router";
import { describe, expect, it } from "vitest";

import { routeTree } from "@/routeTree.gen";

const at = async (address: string) => {
  const router = createRouter({ routeTree, context: { queryClient: new QueryClient() }, history: createMemoryHistory({ initialEntries: [address] }) });
  await router.load();
  return [router.state.location.pathname, router.state.location.search];
};

// Match routes without running loaders or rendering: loaders may need a server or
// network the test run lacks, and jsdom never loads the stylesheets React waits on.
describe("App routing", () => {
  it("matches a page for / instead of falling back to not found", () => {
    const router = createRouter({ routeTree, context: { queryClient: new QueryClient() } });

    const matches = router.matchRoutes("/");

    expect(matches.at(-1)?.routeId).not.toBe(rootRouteId);
  });
  it("keeps old addresses of Signal Trace working", async () => {
    expect(await at("/?q=CVE-2021-44228")).toEqual(["/trace", { q: "CVE-2021-44228" }]);
    expect(await at("/")).toEqual(["/", {}]);
  });
});
