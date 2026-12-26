// One card to take along: the text and the picture hold the whole item, and nothing about the visitor.
import { act, fireEvent, render, screen } from "@testing-library/react";
import { readFileSync } from "node:fs";
import type { ReactNode } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { NewsView } from "@/components/sil/NewsView";
import { cardName, cardText } from "@/lib/sil.card";
import { linesOf, paint } from "@/lib/sil.card-image";
import { NOTHING, remember, setSoftware } from "@/lib/sil.remember";
import { findingSchema } from "@/lib/sil.schema";
import rawEarly from "./fixtures/early.json";
import raw from "./fixtures/news.json";

vi.mock("@tanstack/react-router", () => ({ Link: ({ children }: { children: ReactNode }) => <a href="/trace">{children}</a>, useRouterState: () => false }));
const early = findingSchema.parse(rawEarly);
const items = [...(findingSchema.parse(raw).fixes ?? []), ...(early.fixes ?? [])];
const AT = "2026-12-26T10:36:00Z";

const nothing = () => undefined;

/** A canvas that writes down what is drawn. Every letter is seven wide. */
function pen() {
  const written: { text: string; x: number; y: number }[] = [];
  const made = { written, font: "", fillStyle: "", strokeStyle: "", lineWidth: 1, lineCap: "butt", textAlign: "left", textBaseline: "alphabetic", measureText: (text: string) => ({ width: text.length * 7 }), fillText: (text: string, x: number, y: number) => { written.push({ text, x, y }); }, fillRect: nothing, setLineDash: nothing, beginPath: nothing, stroke: nothing, moveTo: nothing, lineTo: nothing, rect: nothing, arc: nothing };
  return made;
}

beforeEach(() => { act(() => { window.localStorage.clear(); remember(NOTHING); }); });

describe("the text of a card", () => {
  it("holds what is needed to decide, the sources and when it was read", () => {
    for (const n of items) {
      const text = cardText(n, AT);
      for (const part of [n.title, n.impact, n.do, n.said, `https://www.cve.org/CVERecord?id=${n.record}`, "Read on 26 December 2026, 10:36 UTC.", "https://sil.eaimodel.nl"]) expect(text).toContain(part);
      expect(text).not.toMatch(/undefined|null|\n{3}/);
    }
  });
});

describe("the picture of a card", () => {
  it("holds the same words and ends below the last line", () => {
    for (const n of items) {
      const p = pen();
      // @ts-expect-error a canvas for the test: only what is used
      const height = paint(p, n, AT, 0);
      const all = p.written.map((w) => w.text).join(" ");
      for (const part of [n.title, n.impact, n.do, n.said, "Project SIL"]) for (const word of part.split(/\s+/)) expect(all).toContain(word.slice(0, 20));
      expect(Math.max(...p.written.map((w) => w.y))).toBeLessThan(height);
      expect(Math.min(...p.written.map((w) => w.x))).toBeGreaterThan(0);
    }
  });
  it("breaks lines at words, and cuts a word that does not fit", () => {
    expect(linesOf(pen(), "one two three", 56)).toEqual(["one two", "three"]);
    expect(linesOf(pen(), "a verylongname", 35)).toEqual(["a", "veryl", "ongna", "me"]);
    expect(linesOf(pen(), "", 35)).toEqual([]);
  });
  it("has a file name that says which record it is", () => { expect(items.map(cardName)[0]).toBe(`SIL-${items[0]?.record}.png`); });
});

describe("the buttons", () => {
  it("copy one card, and never what the visitor uses", async () => {
    const wrote = vi.fn<(text: string) => Promise<void>>(() => Promise.resolve());
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: wrote } });
    setSoftware("Forgejo 15.0.3", true);
    render(<NewsView finding={early} />);
    expect(screen.getByText("You use Forgejo 15.0.3")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /^Copy ?CVE-2026-159194 as text$/ }));
    await act(async () => { await Promise.resolve(); });
    expect(wrote).toHaveBeenCalledOnce();
    expect(wrote.mock.calls[0]?.[0]).toContain("CVE-2026-159194");
    expect(wrote.mock.calls[0]?.[0]).not.toMatch(/15\.0\.3|You use/);
    for (const file of ["src/lib/sil.card.ts", "src/lib/sil.card-image.ts"]) expect(readFileSync(file, "utf8")).not.toMatch(/sil\.remember|sil\.mine/);
  });
  it("wait until the search is done", () => {
    render(<NewsView finding={{ ...early, final: false }} />);
    expect(screen.queryByRole("button", { name: /^Copy/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Save card/ })).toBeNull();
    expect(screen.getAllByRole("button", { name: /^I use this/ }).length).toBeGreaterThan(0);
  });
});
