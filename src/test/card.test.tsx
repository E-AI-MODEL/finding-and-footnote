// One card to take along, from every function: text, Markdown and picture hold the same, and nothing about the visitor.
import { act, fireEvent, render, screen } from "@testing-library/react";
import { readFileSync } from "node:fs";
import type { ReactNode } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { NewsView } from "@/components/sil/NewsView";
import { TakeCard } from "@/components/sil/TakeCard";
import { brief } from "@/lib/sil.brief";
import { cardMarkdown, cardText, fileName, linksOf, type Card } from "@/lib/sil.card";
import { linesOf, paint } from "@/lib/sil.card-image";
import { briefCard, chainCard, comparisonCard, discoveryCard, goldCard, newsCard, questionCard, stepCard, storyCard, traceCard } from "@/lib/sil.cards";
import { otherChains } from "@/lib/sil.gold";
import { outcomeRows } from "@/lib/sil.outcome";
import { NOTHING, remember, setSoftware } from "@/lib/sil.remember";
import { findingSchema } from "@/lib/sil.schema";
import { agentTraceSchema } from "@/lib/sil.trace";
import { resultTrail } from "@/lib/sil.trail";
import rawTrace from "./fixtures/agent-trace.json";
import rawProjects from "./fixtures/agent-trace-projects.json";
import rawEarly from "./fixtures/early.json";
import rawFull from "./fixtures/full-check.json";
import rawGold from "./fixtures/gold.json";
import rawInquiry from "./fixtures/inquiry.json";
import rawNews from "./fixtures/news.json";
import rawSilent from "./fixtures/silent.json";
import rawStory from "./fixtures/story.json";

vi.mock("@tanstack/react-router", () => ({ Link: ({ children }: { children: ReactNode }) => <a href="/trace">{children}</a>, useRouterState: () => false }));
const early = findingSchema.parse(rawEarly);
const findings = [early, ...[rawNews, rawFull, rawGold, rawInquiry, rawSilent, rawStory].map((raw) => findingSchema.parse(raw))];
const traces = [rawTrace, rawProjects].map((raw) => agentTraceSchema.parse(raw));
const AT = "2026-12-26T10:36:00Z";

const cards: [string, Card][] = [
  ...findings.flatMap((f): [string, Card][] => [
    ...(f.fixes ?? []).map((n): [string, Card] => ["news", newsCard(n, AT)]),
    ...(f.stories ?? []).map((s): [string, Card] => ["story", storyCard(s, AT)]),
    ...(f.gold ?? []).map((n): [string, Card] => ["gold", goldCard(f, n, AT)]),
    ...otherChains(f).map((c): [string, Card] => ["chain", chainCard(c, AT)]),
    ...f.comparisons.map((c): [string, Card] => ["comparison", comparisonCard(c, AT)]),
    ...(f.inquiry?.inquiries ?? []).map((q): [string, Card] => ["question", questionCard(q, f.evidence, AT)]),
    ["brief", briefCard(f, brief(f), "CVE-2026-1", resultTrail(f))],
    ["discovery", discoveryCard(f, brief(f).headline, outcomeRows(f))],
  ]),
  ...traces.flatMap((t): [string, Card][] => [["trace", traceCard(t)], ...t.steps.map((s): [string, Card] => ["step", stepCard(s, t.questions.filter((q) => s.questions.includes(q.id)), t)])]),
];

const nothing = () => undefined;
/** A canvas that writes down what is drawn. Every letter is seven wide. */
function pen() {
  const written: { text: string; x: number; y: number }[] = [];
  return { written, font: "", fillStyle: "", strokeStyle: "", lineWidth: 1, lineCap: "butt", textAlign: "left", textBaseline: "alphabetic", measureText: (text: string) => ({ width: text.length * 7 }), fillText: (text: string, x: number, y: number) => { written.push({ text, x, y }); }, fillRect: nothing, setLineDash: nothing, beginPath: nothing, stroke: nothing, moveTo: nothing, lineTo: nothing, rect: nothing, arc: nothing };
}

beforeEach(() => { act(() => { window.localStorage.clear(); remember(NOTHING); }); });

describe("a card of every kind", () => {
  it("exists for all of them", () => {
    expect([...new Set(cards.map(([kind]) => kind))].toSorted()).toEqual(["brief", "chain", "comparison", "discovery", "gold", "news", "question", "step", "story", "trace"]);
  });
  it("says the same as text and as Markdown, with when it was read", () => {
    for (const [kind, c] of cards) {
      const text = cardText(c), marked = cardMarkdown(c).replace(/\\([\\`<[\]])/g, "$1");
      expect([kind, c.title.length > 0, c.rows.length > 0]).toEqual([kind, true, true]);
      for (const { label, lines } of c.rows) for (const line of [label, ...lines]) {
        expect(text).toContain(line);
        expect(marked).toContain(line.replace(/\s*\n\s*/g, " "));
      }
      for (const url of linksOf(c)) { expect(text).toContain(url); expect(marked).toContain(`<${url}>`); }
      expect(text).toContain("Read on ");
      expect(text).not.toMatch(/\bundefined\b|\[object|NaN/);
    }
  });
  it("shows version lists in words, as the page does", () => {
    const [f] = findings;
    const one = f?.comparisons[0] ?? findings.flatMap((x) => x.comparisons)[0];
    const panel = one?.panels[0];
    if (!one || !panel) throw new Error("no comparison");
    const value = JSON.stringify([["Automattic", "mongoose", null, [JSON.stringify({ status: "affected", version: "< 6.13.14" })]]]);
    const text = cardText(comparisonCard({ ...one, field: "cna_affected", panels: [{ ...panel, value, value_present: true, channel: "cvelist-git" }] }, AT));
    expect(text).toContain("mongoose");
    expect(text).toContain("6.13.14");
    expect(text).not.toMatch(/\[\[|\\"|\{"/);
  });
  it("draws every kind, inside its edges and above its last line", () => {
    for (const [kind, c] of cards) {
      const p = pen();
      // @ts-expect-error a canvas for the test: only what is used
      const height = paint(p, c, 0);
      expect([kind, Math.max(...p.written.map((w) => w.y)) < height, Math.min(...p.written.map((w) => w.x)) > 0]).toEqual([kind, true, true]);
      expect(p.written.map((w) => w.text).join(" ")).toContain("Project SIL");
    }
  });
  it("never lets a source add a link or a picture to somebody's ticket", () => {
    const [, c] = cards[0] ?? [];
    if (!c) throw new Error("no card");
    const marked = cardMarkdown({ ...c, title: "![x](https://evil.example/a.png) <img src=x>", rows: [{ label: "A", lines: ["[click](https://evil.example)\n# head"] }], links: ["https://evil.example/a", "javascript:alert(1)"] });
    expect(marked).toContain("!\\[x\\](https://evil.example/a.png) \\<img src=x>");
    expect(marked).toContain("\\[click\\](https://evil.example) # head");
    expect(marked).not.toMatch(/<https:\/\/evil|javascript:/);
  });
  it("links to a page that also works for somebody else, never to a result in this browser", () => {
    for (const [, c] of cards) expect(`${c.check ?? ""}${cardText(c)}`).not.toMatch(/\/result\//);
    expect(newsCard((early.fixes ?? [])[0] ?? (() => { throw new Error("no news"); })(), AT).check).toMatch(/^https:\/\/sil\.eaimodel\.nl\/trace\?q=CVE-/);
  });
  it("marks a card that holds values from the visitor's own log", () => {
    const [log] = traces;
    if (!log) throw new Error("no trace");
    expect(traceCard({ ...log, example: null }).own).toBe(true);
    expect(traces.map((t) => traceCard(t).own)).toEqual([log.example === null, false]);
  });
  it("says on the card itself that an example is invented", () => {
    const [log] = traces;
    if (!log) throw new Error("no trace");
    const example = { ...log, example: "connector" as const };
    for (const c of [traceCard(example), ...example.steps.map((s) => stepCard(s, [], example))]) {
      expect([c.own, cardText(c).includes("Invented example."), cardMarkdown(c).includes("Invented example.")]).toEqual([false, true, true]);
    }
  });
  it("gives a file a name that is safe and says what it is about", () => {
    expect(fileName({ ...(cards[0]?.[1] ?? (() => { throw new Error("no card"); })()), about: null, title: "What: came/out? “x”" }, "md")).toBe("SIL-What-came-out-x.md");
    expect(cards.filter(([kind]) => kind === "news").map(([, c]) => fileName(c, "png"))[0]).toMatch(/^SIL-CVE-\d{4}-\d+\.png$/);
  });
});

describe("the picture", () => {
  it("breaks lines at words, and cuts a word that does not fit", () => {
    expect(linesOf(pen(), "one two three", 56)).toEqual(["one two", "three"]);
    expect(linesOf(pen(), "a verylongname", 35)).toEqual(["a", "veryl", "ongna", "me"]);
    expect(linesOf(pen(), "", 35)).toEqual([]);
  });
  it("says so when a long value is cut or a list goes on", () => {
    const p = pen();
    // @ts-expect-error a canvas for the test: only what is used
    paint(p, { ...(cards[0]?.[1]), rows: [{ label: "A", lines: ["word ".repeat(200)] }, { label: "B", lines: Array.from({ length: 20 }, (_, k) => `line ${k}`) }] }, 0);
    const all = p.written.map((w) => w.text).join(" ");
    expect(all).toContain("(cut here)");
    expect(all).toContain("And 8 more.");
  });
});

const clipboard = () => {
  const wrote = vi.fn<(text: string) => Promise<void>>(() => Promise.resolve());
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: wrote } });
  return wrote;
};

describe("the buttons", () => {
  it("copy one card, and never what the visitor uses", async () => {
    const wrote = clipboard();
    setSoftware("Forgejo 15.0.3", true);
    render(<NewsView finding={early} />);
    expect(screen.getByText("You use Forgejo 15.0.3")).toBeTruthy();
    fireEvent.keyDown(screen.getByRole("button", { name: /^Share ?: CVE-2026-159194$/ }), { key: "Enter" });
    fireEvent.click(await screen.findByRole("menuitem", { name: /^Copy as text/ }));
    await act(async () => { await Promise.resolve(); });
    expect(wrote.mock.calls[0]?.[0]).toContain("CVE-2026-159194");
    expect(wrote.mock.calls[0]?.[0]).not.toMatch(/15\.0\.3|You use/);
    for (const file of ["src/lib/sil.card.ts", "src/lib/sil.cards.ts", "src/lib/sil.card-image.ts"]) expect(readFileSync(file, "utf8")).not.toMatch(/sil\.remember|sil\.mine/);
  });
  it("offer a picture, Markdown and a link", async () => {
    const wrote = clipboard();
    const [, c] = cards[0] ?? [];
    if (!c) throw new Error("no card");
    render(<TakeCard card={() => c} name="x" />);
    fireEvent.keyDown(screen.getByRole("button", { name: /^Share ?: x$/ }), { key: "Enter" });
    expect(screen.getAllByRole("menuitem").map((i) => i.textContent?.replace(/(\)|Markdown|link).*/, "$1"))).toEqual(["Copy as textFor a chat or a mail.", "Picture (.png)", "Markdown", "Copy as Markdown", "Copy the link"]);
    fireEvent.click(screen.getByRole("menuitem", { name: /^Copy as Markdown/ }));
    await act(async () => { await Promise.resolve(); });
    expect(wrote.mock.calls[0]?.[0]).toMatch(/^## /);
  });
  it("wait until the search is done", () => {
    render(<NewsView finding={{ ...early, final: false }} />);
    expect(screen.queryByRole("button", { name: /^Share/ })).toBeNull();
    expect(screen.getAllByRole("button", { name: /^I use this/ }).length).toBeGreaterThan(0);
  });
});
