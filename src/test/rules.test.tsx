// How current a result is, and what happens when sources disagree: what the site says has to be what the code does.
import { render, screen } from "@testing-library/react";
import { readFileSync } from "node:fs";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";

import { ReadAt } from "@/components/sil/ReadAt";
import { CHANGES } from "@/data/changes";
import { DISAGREE, ORDER } from "@/data/rules";
import { readAge } from "@/lib/sil.age";

vi.mock("@tanstack/react-router", () => ({ Link: ({ children }: { children: ReactNode }) => <a href="/trace">{children}</a> }));
const python = (file: string) => readFileSync(`backend/sil_explorer/${file}`, "utf8");

describe("how current a result is", () => {
  const at = "2026-12-26T17:16:00+00:00", after = (hours: number) => new Date(at).getTime() + hours * 3_600_000;
  it("names the moment, and warns from one day on", () => {
    expect(readAge(at, after(1))).toEqual({ read: "Read from the sources on 26 December 2026, 17:16 UTC", old: null });
    expect(readAge(at, after(23.9)).old).toBeNull();
    expect(readAge(at, after(24)).old).toContain("read a day ago");
    expect(readAge(at, after(71)).old).toContain("read 2 days ago");
    expect(readAge("no date", after(1)).old).toBeNull();
  });
  it("shows the warning with the result", () => {
    render(<ReadAt at="2020-01-01T10:00:00Z" />);
    expect(screen.getByText(/Records can have changed since/)).toBeTruthy();
  });
  it("lists the changes of the site newest first", () => {
    const days = CHANGES.map(([day]) => day);
    expect(days).toEqual(days.toSorted().toReversed());
    for (const day of days) expect(day).toMatch(/^\d{4}-\d\d-\d\d$/);
  });
});

describe("the rules on the site are the rules in the code", () => {
  it("takes the author's own rating first, then what others added", () => {
    const body = /def _metrics\(doc\):[\s\S]+?\n\n\n/.exec(python("fixes.py"))?.[0] ?? "";
    expect(body.indexOf('c.get("cna")')).toBeGreaterThan(0);
    expect(body.indexOf('c.get("cna")')).toBeLessThan(body.indexOf('c.get("adp")'));
  });
  it("puts the news in the order that it names", () => {
    expect(python("fixes.py")).toContain('key=lambda r: (r["exploited"] is not True and r["kind"] != "attacked", r["level"] != "alert", r["level"] != "confirmed" and level(r) > 1, level(r))');
    expect(ORDER).toHaveLength(5);
    expect(DISAGREE.map(([name]) => name)).toContain("No answer");
  });
});
