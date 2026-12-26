// What one function knows, the others say too; changes in bulk are told once; and an answer for one system is not given to another.
import { render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";

import { NewsView } from "@/components/sil/NewsView";
import { StoryView } from "@/components/sil/StoryView";
import { Working } from "@/components/sil/Working";
import { brief } from "@/lib/sil.brief";
import { storyCard } from "@/lib/sil.cards";
import { answerText, matchesIn } from "@/lib/sil.mine";
import { NOTHING } from "@/lib/sil.remember";
import { findingToExport, findingToMarkdown, readReportBundle } from "@/lib/sil.report";
import { findingSchema, type Finding } from "@/lib/sil.schema";
import { startPoints } from "@/lib/sil.start";
import { untold } from "@/lib/sil.story";
import { planSourceRequest } from "@/lib/source-proxy";
import rawMarked from "./fixtures/marked.json";
import rawStory from "./fixtures/story.json";

vi.mock("@tanstack/react-router", () => ({ Link: ({ children }: { children: ReactNode }) => <a href="/trace">{children}</a>, useRouterState: () => false }));
const marked = findingSchema.parse(rawMarked);
const story = findingSchema.parse(rawStory);

describe("a trace of one CVE", () => {
  it("opens with the attack that the publisher marked, not with a product entry", () => {
    expect(marked.scope.mode).toBe("identifier");
    expect(brief(marked).headline).toBe("Now marked as used in attacks: CVE-2026-95606 in The Events Calendar. CISA's list does not have it.");
    render(<NewsView finding={marked} />);
    expect(screen.getByText(/Patchstack says so, with a mark in the record/)).toBeTruthy();
    expect(screen.getByText(/CISA noted on 7 October 2026 that attackers can automate the attack/)).toBeTruthy();
    expect(screen.queryByText(/not the record/)).toBeNull();
  });
  it("names the file that was read next to the page for a reader", () => {
    render(<NewsView finding={marked} />);
    expect(screen.getByRole("link", { name: /The file that was read/ }).getAttribute("href")).toMatch(/known_exploited_vulnerabilities\.json$/);
    expect(findingToMarkdown(marked)).toContain("(the file that was read: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)");
    expect(readReportBundle(JSON.stringify(findingToExport(marked)))?.finding.run_id).toBe(marked.run_id);
  });
  it("asks CIRCL about that one record only", () => {
    expect(planSourceRequest("vulnerability.circl.lu", "/api/kev/", "vuln_id=CVE-2026-95606&per_page=100")).not.toBeNull();
    for (const query of ["vuln_id=x&per_page=100", "vuln_id=CVE-2026-95606&per_page=1000", "vuln_id=CVE-2026-95606&per_page=100&author=x"]) expect(planSourceRequest("vulnerability.circl.lu", "/api/kev/", query)).toBeNull();
  });
});

describe("records that changed together", () => {
  const one = story.stories?.[0];
  const change = story.comparisons.find((c) => c.kind === "revision" && c.field === "cna_affected");
  if (!one || !change) throw new Error("no story");
  const ids = ["CVE-2026-131012", "CVE-2026-131081", "CVE-2026-141833"];
  const group = { ...one, id: "s:group", record: ids[0] ?? "", records: ids, title: "3 CVE records of Chrome changed their affected versions, within 1 minute.", places: [] };
  const many: Finding = { ...story, stories: [group], comparisons: ids.map((record, i) => ({ ...change, id: `C${i + 1}`, record, relevant: true })) };

  it("are one place to start, not three times the same line", () => {
    const points = startPoints(many);
    expect(points.filter((p) => p.title === group.title)).toHaveLength(1);
    expect(points.some((p) => p.title.includes("CVE-2026-131081"))).toBe(false);
    expect(points[0]?.cves).toEqual(ids);
  });
  it("can each be followed, and are named by what else changed when there is news above", () => {
    const { unmount } = render(<StoryView at={null} finding={many} />);
    for (const id of ids) expect(screen.getByText(`Follow ${id}`)).toBeTruthy();
    expect(screen.getByText("What happened")).toBeTruthy();
    unmount();
    render(<StoryView at={null} finding={{ ...many, fixes: marked.fixes }} />);
    expect(screen.getByText("What else changed")).toBeTruthy();
    expect(storyCard(group, "2026-12-26T10:00:00Z").title).toBe(group.title);
  });
  it("are not told again when the news holds every one of them", () => {
    const news = (marked.fixes ?? []).map((n) => ({ ...n, records: ids }));
    expect(untold({ ...many, fixes: news })).toEqual([]);
    expect(untold({ ...many, fixes: news.map((n) => ({ ...n, records: ids.slice(0, 2) })) })).toHaveLength(1);
  });
});

describe("a version that is about one system", () => {
  const news = (marked.fixes ?? [])[0];
  if (!news) throw new Error("no news");
  it("says for which system it is", () => {
    const line = { record: "CVE-2026-141841", maker: "Google", product: "Chrome on Android", package: null, registry: null, clear: true, default: "unknown" as const, rows: [{ from: "0", before: "159.0.8154.58", last: null, fixed: null, status: "affected" as const }] };
    const [match] = matchesIn({ ...news, names: ["Google Chrome"], affected: [line] }, { software: [{ name: "Google Chrome", on: true, version: "158.0.8127.107" }], packages: NOTHING.packages });
    if (!match) throw new Error("no match");
    expect(answerText(match)).toBe("CVE-2026-141841 lists 158.0.8127.107 as affected, for Chrome on Android only. The first version without this problem is 159.0.8154.58.");
    expect(answerText({ ...match, product: "Chrome" })).not.toContain("only");
  });
});

it("gives the first line of a running check room", () => {
  render(<Working title="Fetching records" />);
  expect(screen.getByRole("region", { name: "Fetching records" }).className).toContain("panel-working");
});
