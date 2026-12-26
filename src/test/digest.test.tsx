// The news in everyday words: fixed sentences from recorded values, to scan and to pass on.
import { fireEvent, render, screen, within } from "@testing-library/react";
import { readFileSync } from "node:fs";
import type { ReactNode } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { NewsView } from "@/components/sil/NewsView";
import { cardText } from "@/lib/sil.card";
import { digestCard, pickedBy } from "@/lib/sil.digest";
import type { News } from "@/lib/sil.news";
import { setSoftware } from "@/lib/sil.remember";
import { findingSchema } from "@/lib/sil.schema";
import { inPlain } from "@/lib/sil.words";
import rawEarly from "./fixtures/early.json";
import rawMarked from "./fixtures/marked.json";
import rawNews from "./fixtures/news.json";

vi.mock("@tanstack/react-router", () => ({ Link: ({ children }: { children: ReactNode }) => <a href="/trace">{children}</a> }));
const early = findingSchema.parse(rawEarly), marked = findingSchema.parse(rawMarked), fixed = findingSchema.parse(rawNews);
const only = (news: News[] | undefined, kind = "attacked"): News => { const n = news?.find((x) => x.kind === kind); if (!n) throw new Error("no news"); return n; };
const dot = (name: string, value: string, state: "same" | "differs" | "unseen" = "same") => ({ name, value, state });
/** The words behind the colons of one Python dictionary. */
const values = (file: string, line: RegExp) => [...(line.exec(readFileSync(`backend/sil_explorer/${file}`, "utf8"))?.[1] ?? "").matchAll(/: "([^"]+)"/g)].map((m) => m[1] ?? "");

beforeEach(() => { localStorage.clear(); });

describe("one item in everyday words", () => {
  it("says what the records say, who says it and what to ask", () => {
    expect(inPlain(only(marked.fixes))).toMatchObject({ about: "The Events Calendar", text: "A weakness in it has been used in attacks, according to Patchstack.", ask: "Do we use it, and do we run the fixed version? The fix is in 6.17.4.1.", sure: "One source so far" });
    expect(inPlain(only(early.fixes))).toMatchObject({ about: "Forgejo", what: "Forgejo is a self-hosted lightweight software forge.", text: "A weakness in it has been used in attacks, according to its CVE record.", sure: "One source so far" });
    expect(inPlain({ ...only(early.fixes), said: "MITRE says so in the record. It is also in Previdian." }).sure).toBe("Also in Previdian");
    expect(inPlain(only(early.fixes, "fresh"))).toMatchObject({ about: "MiCollab (Mitel)", what: null, text: "It has a new critical weakness that somebody can try over the network without an account. Earlier weaknesses in it were used in attacks.", ask: "Do we use it? Ask the maker which version has the fix.", sure: "Early warning" });
    expect(inPlain(only(fixed.fixes, "incomplete"))).toMatchObject({ text: "The version that fixed an earlier weakness is open to a later one.", ask: "Do we use it, and did we stop at 6.2.3? The fix is now in 6.2.6.", sure: "Seen in a second place" });
  });
  it("keeps a doubt a doubt, and names no version that the drawing does not have", () => {
    const n = only(early.fixes);
    const text = (value: string) => inPlain({ ...n, trail: [dot("CVE record", value), dot("Fixed in", "Ask the maker", "unseen")] });
    expect(text("Maybe used").text).toContain("may already have been used");
    expect(text("Attack code exists").text).toContain("has working attack code");
    expect(text("Used in attacks").ask).not.toMatch(/\d/);
    const { trail: _trail, ...older } = n;
    expect(inPlain(older).text).toBe("A record speaks about attacks on it.");
    expect(inPlain({ ...n, records: ["CVE-2026-1", "CVE-2026-2", "CVE-2026-3"] }).text).toMatch(/^At least one of 3 weaknesses has been/);
  });
  it("keeps the system that the news is limited to", () => {
    const n = only(fixed.fixes, "incomplete");
    const about = (title: string) => inPlain({ ...n, use: "Google Chrome", affected: [], title }).about;
    expect(about("Updated Chrome on Android to 158.0.8127.107? It is still affected by CVE-2026-141841.")).toBe("Google Chrome on Android");
    expect(about("Updated Chrome on Mac and Linux to 158.0.8127.107? It is still affected by CVE-2026-141841.")).toBe("Google Chrome on Mac and Linux");
    expect(about("Updated Chrome to 158.0.8127.107? It is still affected by CVE-2026-141841.")).toBe("Google Chrome");
  });
  it("has a sentence for every value that the engine can put in the drawing", () => {
    const words = readFileSync("src/lib/sil.words.ts", "utf8");
    const all = [...values("early.py", /^DOT = \{(.+)\}$/m), ...values("fixes.py", /_dot\(n, \{(.+?)\}\[row\["form"\]\]/)];
    expect(all.length).toBeGreaterThan(6);
    for (const value of all) expect(words).toContain(`"${value}": "`);
  });
});

describe("the digest", () => {
  it("stands above the cards once a check is done, and goes to the card", () => {
    const { container } = render(<NewsView finding={early} />);
    const digest = within(screen.getByRole("region", { name: "Digest" }));
    expect(digest.getAllByRole("heading", { level: 3 }).map((h) => h.textContent)).toEqual((early.fixes ?? []).map((n) => inPlain(n).about));
    expect(container.querySelector("li.sil-news-card")?.textContent).not.toContain("In short");
    const target = vi.fn();
    Element.prototype.scrollIntoView = target;
    const [, second] = digest.getAllByRole("button", { name: /^Details of/ });
    if (!second) throw new Error("no second item");
    fireEvent.click(second);
    expect(target).toHaveBeenCalled();
    expect(document.activeElement?.className).toContain("sil-news-card");
    expect(document.activeElement?.querySelector("details")?.open).toBe(true);
  });
  it("is left out for one item, and while the check still runs", () => {
    const { rerender } = render(<NewsView finding={marked} />);
    expect(screen.queryByRole("region", { name: "Digest" })).toBeNull();
    expect(screen.getByText("In short")).toBeTruthy();
    rerender(<NewsView finding={{ ...early, final: false }} />);
    expect(screen.queryByRole("region", { name: "Digest" })).toBeNull();
  });
  it("is passed on without anything about the visitor", () => {
    const before = cardText(digestCard(early, early.observed_at));
    setSoftware("MiCollab", true);
    expect(cardText(digestCard(early, early.observed_at))).toBe(before);
    expect(before).toContain("Ask: Do we use it");
    for (const n of early.fixes ?? []) expect(before).toContain(n.record);
  });
  it("shows how the news was picked with the numbers of this check", () => {
    const read = early.sources.filter((s) => s.retrieved > 0);
    expect(pickedBy(early)[0]).toContain(`from ${read.length} source`);
    expect(pickedBy({ fixes: early.fixes })[0]).toMatch(/^Three things make news/);
  });
});
