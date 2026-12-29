// A fix that turned out not to be one: it leads every view, in plain words, and stays bound to its evidence.
import { render, screen } from "@testing-library/react";
import { readFileSync } from "node:fs";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";

import { NewsView } from "@/components/sil/NewsView";
import { SeverityScale } from "@/components/sil/SeverityScale";
import { CHECKS } from "@/components/sil/WhichOne";
import { brief } from "@/lib/sil.brief";
import { findingForAssistant } from "@/lib/sil.handoff";
import { repeatRun } from "@/lib/sil.format";
import { runTitle } from "@/lib/sil.labels";
import { newsRows } from "@/lib/sil.news";
import { FUNCTIONS } from "@/lib/sil.places";
import { copySummary, findingToExport, findingToMarkdown, readReport, verifyAuditDigest } from "@/lib/sil.report";
import { findingSchema } from "@/lib/sil.schema";
import rawEarly from "./fixtures/early.json";
import rawInquiry from "./fixtures/inquiry.json";
import raw from "./fixtures/news.json";

vi.mock("@tanstack/react-router", () => ({ Link: ({ children }: { children: ReactNode }) => <a href="/trace">{children}</a> }));
const finding = findingSchema.parse(raw);
const early0 = findingSchema.parse(rawEarly);
const TITLE = finding.fixes?.[0]?.title ?? "none";

describe("news", () => {
  it("is the first thing in every form of the result", () => {
    expect(brief(finding).headline).toBe(TITLE);
    for (const text of [findingToMarkdown(finding), findingForAssistant(finding)]) expect(text.startsWith(`> # HIGH ALERT: ${TITLE}`)).toBe(true);
    expect(copySummary(finding).startsWith(`HIGH ALERT: ${TITLE}`)).toBe(true);
  });
  it("says what happened, why it matters, who says so, who is behind and what to do", () => {
    const [n] = finding.fixes ?? [];
    if (!n) throw new Error("no news");
    expect(n.title).toBe("Updated Apache ActiveMQ Broker to 6.2.3 for CVE-2026-34197? It is still open to CVE-2026-45505.");
    expect(newsRows(n).map(([label]) => label)).toEqual(["In short", "What is it", "What happened", "Why it matters", "What to do", "Who says so", "Who is that", "Still behind"]);
    const rows = new Map(newsRows(n).map(([label, text]) => [label, text] as const));
    expect(rows.get("What is it")).toMatch(/^Apache ActiveMQ is an open source Java-based message broker/);
    expect(rows.get("Who is that")).toContain("a non-profit foundation, run almost entirely by volunteers");
    expect(rows.get("Why it matters")).toContain("CISA lists the earlier one, CVE-2026-34197, as used in attacks.");
    expect(rows.get("What to do")).toContain("6.2.6");
  });
  it("is a high alert only at that level, and folds what comes after the third", () => {
    const { rerender } = render(<NewsView finding={finding} />);
    expect(screen.getByRole("alert", { name: "High alert" })).toBeTruthy();
    const [n] = finding.fixes ?? [];
    if (!n) throw new Error("no news");
    rerender(<NewsView finding={{ fixes: [1, 2, 3, 4, 5].map((k) => ({ ...n, id: `f:${k}`, level: "single" as const })) }} />);
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByRole("region", { name: "One source so far" })).toBeTruthy();
    expect(screen.getByText("2 more: one source so far")).toBeTruthy();
  });
  it("opens with what somebody needs to decide, and keeps the rest behind one tap", () => {
    const { container } = render(<NewsView finding={finding} />);
    const card = container.querySelector("li");
    const labels = [...(card?.querySelectorAll("dt") ?? [])].map((dt) => [dt.textContent, dt.closest("details, [data-disclosure]") !== null || dt.closest(".sil-card-fold") !== null]);
    expect(labels.filter(([, folded]) => !folded).map(([label]) => label)).toEqual(["Why it matters", "What to do"]);
    expect(labels.filter(([, folded]) => folded).map(([label]) => label)).toEqual(["In short", "What is it", "What happened", "Who says so", "Who is that", "Still behind"]);
    // With an effect to read, that takes the place of why it matters.
    const [n] = finding.fixes ?? [];
    if (!n) throw new Error("no news");
    const effect = { record: n.record, says: "An attacker comes in over the network without an account.", by: "Apache", kinds: [], products: ["Apache ActiveMQ"], product_count: 1 };
    const { container: other } = render(<NewsView finding={{ fixes: [{ ...n, effect }] }} />);
    expect([...other.querySelectorAll("li dt")].filter((dt) => !dt.closest("details, [data-disclosure]")).map((dt) => dt.textContent)).toEqual(["What to do"]);
    expect(other.textContent).toContain("What can happen");
  });
  it("links what it says about a product and an organisation to its source, and refuses a file that links elsewhere", () => {
    render(<NewsView finding={finding} />);
    expect(screen.getByRole("link", { name: /^endoflife\.date/ }).getAttribute("href")).toBe("https://endoflife.date/apache-activemq");
    const file = JSON.stringify(findingToExport(finding));
    expect(readReport(file)).not.toBeNull();
    expect(readReport(file.replaceAll("https://endoflife.date/apache-activemq", "https://example.org/"))).toBeNull();
  });
  it("survives a saved report and breaks the checksum when it is changed", async () => {
    expect(readReport(JSON.stringify(findingToExport(finding)))?.fixes).toEqual(finding.fixes);
    expect(await verifyAuditDigest(finding)).toBe(true);
    const other = structuredClone(finding);
    if (other.fixes?.[0]) other.fixes[0].title = "Everything is on fire";
    expect(await verifyAuditDigest(other)).toBe(false);
  });
});

describe("the contract with the engine", () => {
  it("accepts the request limit that Discovery uses, and the one of older files", () => {
    const limit = Number(/"max_requests": (\d+)/.exec(readFileSync("backend/sil_explorer/inquiry.py", "utf8"))?.[1]);
    expect(limit).toBeGreaterThan(0);
    for (const n of [limit, 180]) expect(findingSchema.safeParse({ ...rawInquiry, inquiry: { ...rawInquiry.inquiry, request_limit: n } }).success).toBe(true);
  });
});

describe("early news", () => {
  const early = findingSchema.parse(rawEarly);
  it("leads with what the record says about attacks, and is no high alert while one source says it", () => {
    expect(brief(early).headline).toBe("Already used in attacks: CVE-2026-159194 in Forgejo. CISA's list does not have it.");
    render(<NewsView finding={early} />);
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByRole("region", { name: "Early news" })).toBeTruthy();
    expect(findingToMarkdown(early).startsWith("> # EARLY NEWS: Already used in attacks")).toBe(true);
  });
  it("opens files from before the list of records existed, and keeps the new ones whole", () => {
    expect(readReport(JSON.stringify(findingToExport(early)))?.fixes).toEqual(early.fixes);
    const older = { ...rawEarly, fixes: rawEarly.fixes.map(({ records: _records, ...n }) => n) };
    expect(findingSchema.safeParse(older).success).toBe(true);
  });
});

describe("Nuggets as a function of its own", () => {
  it("can be repeated as what it was, also for one CVE", () => {
    const scope = { ...early0.scope, mode: "nuggets" };
    expect(repeatRun({ ...scope, identifiers: [] })).toEqual({ question: "", nuggets: { cve: null } });
    expect(repeatRun({ ...scope, identifiers: ["CVE-2026-34197"] })).toEqual({ question: "", nuggets: { cve: "CVE-2026-34197" } });
    expect(runTitle({ identifiers: [], keywords: [], mode: "nuggets" })).toBe("Nuggets");
  });
});

describe("how severe, who has it and who says it", () => {
  it("shows the level in words next to the colour, and says so when there is none", () => {
    const { rerender, container } = render(<SeverityScale rating="High (8.8)" />);
    expect(screen.getByText("High, 8.8 out of 10")).toBeTruthy();
    expect(container.querySelectorAll("[data-on]")).toHaveLength(3);
    rerender(<SeverityScale rating={null} />);
    expect(screen.getByText("No severity rating yet")).toBeTruthy();
    expect(container.querySelectorAll("[data-on]")).toHaveLength(0);
  });
  it("draws which record lags behind, and still opens an item from before the drawing existed", () => {
    render(<NewsView finding={early0} />);
    expect(screen.getByRole("img", { name: /CISA's list: Does not have it \(differs\)/ })).toBeTruthy();
    expect(screen.getByText(/It is not the maker: that is Forgejo/)).toBeTruthy();
    const older = { fixes: early0.fixes?.map(({ trail: _trail, who: _who, ...n }) => n) };
    const { container } = render(<NewsView finding={older} />);
    expect(container.querySelectorAll("svg.sil-reader-wire")).toHaveLength(0);
  });
  it("uses one name for each function in the menu, on the home page and in the explanation", () => {
    expect(CHECKS.map((c) => [c.to, c.name, c.when])).toEqual(FUNCTIONS.map((f) => [f.to, f.label, f.detail]));
  });
});
