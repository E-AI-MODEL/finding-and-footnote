import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { readFileSync } from "node:fs";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("@tanstack/react-router", () => ({ Link: ({ children }: { children: ReactNode }) => <a href="/x">{children}</a>, useNavigate: () => vi.fn() }));

import { HomeNews } from "@/components/sil/HomeNews";
import { findingSchema } from "@/lib/sil.schema";
import { isFresh, readShared } from "@/lib/sil.shared";

const { fixes = [] } = findingSchema.parse(JSON.parse(readFileSync("src/test/fixtures/early.json", "utf8")));
const file = (hours: number) => ({ schema: "sil-explorer/shared-news/v1", observed_at: new Date(Date.now() - hours * 3_600_000).toISOString(), engine_commit: "", run: "", card: fixes[1]?.id, shown: [], fixes });
function home(reply: () => Promise<Response>, typed = "") {
  vi.stubGlobal("fetch", vi.fn(reply));
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><HomeNews typed={typed} /></QueryClientProvider>);
}
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("the news on the home page", () => {
  it("shows every item, the one whose turn it is first, with the time of reading", async () => {
    home(async () => Response.json(file(2)));
    await screen.findByText(/^Read from the sources on/);
    const items = screen.getAllByText(/^Look up CVE-/).map((link) => link.textContent);
    expect(items[0]).toBe(`Look up ${fixes[1]?.record}`);
    expect(items).toHaveLength(fixes.length);
    expect(screen.getByText(/^Read from the sources on/)).toBeTruthy();
  });
  it("shows only the news about the product that somebody types, and says so when there is none", async () => {
    const wanted = fixes.find((n) => n.use && n.names?.length);
    home(async () => Response.json(file(2)), wanted?.use ?? "");
    await screen.findByRole("heading", { name: `Findings: ${wanted?.use}` });
    const shown = screen.getAllByText(/^Look up CVE-/).map((item) => item.textContent);
    expect(shown).toContain(`Look up ${wanted?.record}`);
    expect(shown.length).toBeLessThan(fixes.length);
    cleanup();
    home(async () => Response.json(file(2)), "Nonexistentproduct");
    expect(await screen.findByText(/^Nothing about “Nonexistentproduct” in this list/)).toBeTruthy();
  });
  it("shows no news and no example when the news is older than twelve hours or cannot be read", async () => {
    home(async () => Response.json(file(13)));
    expect(await screen.findByText("No recent findings loaded.")).toBeTruthy();
    expect(screen.queryAllByText(/^Look up CVE-/)).toHaveLength(0);
    cleanup();
    home(async () => new Response("", { status: 404 }));
    await waitFor(() => expect(screen.getByText("No recent findings loaded.")).toBeTruthy());
    expect(screen.queryAllByText(/^Look up CVE-/)).toHaveLength(0);
    expect(readFileSync("src/components/sil/HomeNews.tsx", "utf8")).not.toMatch(/CVE-\d{4}-\d/);
  });
  it("refuses a file that is not the agreed one, or that links elsewhere", () => {
    expect(readShared({ ...file(1), schema: "x" })).toBeNull();
    const [n] = fixes;
    const effect = { record: "CVE-2026-1", says: null, by: null, kinds: [{ id: "CWE-79", name: "x", can: ["x"], url: "https://example.org/" }], products: [], product_count: 0 };
    expect(readShared({ ...file(1), fixes: [{ ...n, effect }] })).toBeNull();
    expect(readShared({ ...file(1), fixes: [] })?.news).toEqual([]);
  });
  it("counts from the moment of reading", () => {
    const now = Date.parse("2026-12-29T18:00:00Z");
    expect([isFresh("2026-12-29T06:00:00Z", now), isFresh("2026-12-29T05:59:59Z", now), isFresh("2026-12-30T06:00:00Z", now), isFresh(null, now)]).toEqual([true, false, false, false]);
  });
});
