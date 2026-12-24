import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { Suggestions } from "@/components/sil/Suggestions";

const kev = [
  { cve: "CVE-2099-10001", name: "Example Writer", added: "2099-01-02" },
  { cve: "CVE-2099-10002", name: "Example Reader", added: "2099-01-01" },
  { cve: "CVE-2099-10003", name: "Example Canvas", added: "2099-01-01" },
];
const updates = {
  kind: "updated", at: "2099-01-02T18:00:00Z", total: 3,
  items: [
    { cve: "CVE-2099-10004", title: "Example Library" },
    { cve: "CVE-2099-10001", title: "Also reported by the CVE Program" },
    { cve: "CVE-2099-10005", title: null },
  ],
};

function show(disabled = false, failed = false) {
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    if (failed || !["/api/trending", "/api/newest"].includes(url)) return new Response(null, { status: 502 });
    return Response.json(url === "/api/trending" ? kev : updates);
  }));
  const onPick = vi.fn();
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><Suggestions disabled={disabled} onPick={onPick} /></QueryClientProvider>);
  return onPick;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("direct Signal Trace suggestions", () => {
  it("shows three records, and clicking one passes its exact ID next to the topics", async () => {
    const pick = show();
    const item = await screen.findByRole("button", { name: /Example Library/ });
    const first = screen.getByRole("list", { name: "Recent vulnerability records" });
    expect(within(first).getAllByRole("button")).toHaveLength(3);
    fireEvent.click(item);
    expect(pick).toHaveBeenCalledExactlyOnceWith("CVE-2099-10004");
  });

  it("opens more updates in a drawer, deduplicates by ID and opens the selected record directly", async () => {
    const pick = show();
    fireEvent.click(await screen.findByRole("button", { name: "More recent updates" }));
    const dialog = await screen.findByRole("dialog", { name: "Recent updates" });
    const rows = within(dialog).getByRole("list", { name: "Recent vulnerability records" });
    expect(within(rows).getAllByRole("button")).toHaveLength(5);
    const item = within(rows).getByRole("button", { name: /CVE-2099-10005/ });
    fireEvent.click(item);
    expect(pick).toHaveBeenCalledExactlyOnceWith("CVE-2099-10005");
  });

  it("does not start a second check while busy or substitute fake results for unavailable feeds", async () => {
    const pick = show(true);
    const item = await screen.findByRole("button", { name: /Example Writer/ });
    expect(item).toBeDisabled();
    fireEvent.click(item);
    expect(pick).not.toHaveBeenCalled();
    cleanup();
    show(false, true);
    expect(await screen.findByText("No recent records available. You can still search above.")).toBeVisible();
    expect(screen.queryByRole("list", { name: "Recent vulnerability records" })).not.toBeInTheDocument();
  });

  it("starts a topic with one tap, also when no feed answers", async () => {
    const pick = show(false, true);
    const topics = screen.getByRole("list", { name: /pick a topic/i });
    expect(within(topics).getAllByRole("button")).toHaveLength(8);
    fireEvent.click(within(topics).getByRole("button", { name: "Exploited now" }));
    expect(pick).toHaveBeenCalledExactlyOnceWith("exploited now");
    expect(screen.getByText(/not every zero-day is on that list/)).toBeVisible();
  });
});
