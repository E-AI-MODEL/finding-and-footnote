import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { findingSchema } from "@/lib/sil.schema";
import { clearView, selectNews, facets } from "@/lib/sil.window";
import { FindingFilters, useWindow } from "@/components/sil/FindingFilters";
import { PeriodDial } from "@/components/sil/ResearchDial";
import raw from "./fixtures/early.json";

const sample = findingSchema.parse(raw).fixes?.[0];
if (!sample || !sample.steps[0]) throw new Error("Missing test finding");
const step = sample.steps[0];
const item = {
  ...sample,
  title: "School authentication",
  what: "Education",
  steps: [{ ...step, at: "2026-03-01T10:00:00Z" }],
};
const now = Date.parse("2026-03-01T12:00:00Z");
function Controls() {
  const state = useWindow([item], now);
  return <FindingFilters state={state} />;
}
afterEach(() => {
  cleanup();
  localStorage.clear();
});
describe("mobile workspace", () => {
  it("uses adjacent periods, excluding day-only records from hourly claims", () => {
    const older = { ...item, id: "older", steps: [{ ...step, at: "2026-03-01T09:00:00Z" }] };
    const day = { ...item, id: "day", steps: [{ ...step, at: "2026-03-01" }] };
    const records = [item, day, older];
    const result = selectNews(records, { ...clearView, hours: 3, compare: true }, now);
    expect(result.items).toEqual([item]);
    expect(result.previous).toEqual([older]);
    expect(result.undated).toBe(1);
    expect(selectNews(records, clearView, now).items).toEqual(records);
  });
  it("matches within facets and never rewrites a result", () => {
    expect(facets(item).Sector).toContain("Education");
    expect(
      selectNews(
        [item],
        { ...clearView, Sector: ["Education", "Finance"], Topic: ["Identity"] },
        now,
      ).items,
    ).toEqual([item]);
    expect(
      selectNews(
        [item],
        { ...clearView, Sector: ["Education"], Product: ["not in these records"] },
        now,
      ).items,
    ).toEqual([]);
  });
  it("applies a dial selection and restores it locally", () => {
    render(<Controls />);
    fireEvent.click(screen.getByRole("button", { name: "Sector · All" }));
    fireEvent.click(screen.getByRole("button", { name: "Education" }));
    fireEvent.click(screen.getByText("Apply"));
    cleanup();
    render(<Controls />);
    expect(screen.getByRole("button", { name: "Sector · Education" })).toBeTruthy();
    fireEvent.click(screen.getByText("Reset"));
    expect(screen.getByRole("button", { name: "Sector · All" })).toBeTruthy();
  });
  it("chooses exact hours without starting a run", () => {
    let selected = 12;
    render(
      <PeriodDial
        hours={12}
        choose={(h) => {
          selected = h;
        }}
      />,
    );
    fireEvent.click(screen.getByText("Adjust"));
    fireEvent.keyDown(screen.getByRole("slider"), { key: "ArrowLeft" });
    expect(selected).toBe(12);
    fireEvent.click(screen.getByText("Apply"));
    expect(selected).toBe(11);
  });
});
