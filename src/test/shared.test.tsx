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
function home(reply: () => Promise<Response>) {
  vi.stubGlobal("fetch", vi.fn(reply));
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><HomeNews /></QueryClientProvider>);
}
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("the card on the home page", () => {
  it("shows the item whose turn it is, with the time of reading", async () => {
    home(async () => Response.json(file(2)));
    expect(await screen.findByRole("heading", { name: fixes[1]?.title ?? "" })).toBeTruthy();
    expect(screen.getByText("Check it yourself")).toBeTruthy();
    expect(screen.getByText(/^Read from the sources on/)).toBeTruthy();
  });
  it("shows no card and no example when the news is older than twelve hours or cannot be read", async () => {
    home(async () => Response.json(file(13)));
    expect(await screen.findByRole("heading", { name: "See what changed in the last three days" })).toBeTruthy();
    cleanup();
    home(async () => new Response("", { status: 404 }));
    await waitFor(() => expect(screen.getByRole("heading").textContent).toBe("See what changed in the last three days"));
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
