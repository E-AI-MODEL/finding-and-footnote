import { readFileSync } from "node:fs";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { TraceProjects } from "@/components/sil/TraceProjects";
import { agentTraceSchema, projectFacts, traceToMarkdown, type TraceProject } from "@/lib/sil.trace";

const project = (repo: string, more: Partial<TraceProject> = {}): TraceProject => ({
  repo, title: `Title of ${repo}`, url: `https://github.com/${repo}/issues/1`, issues: 1, answers: 0, pulls: 0, merged: 0, flag: false, many: false, suggested: false, followed: false, ...more,
});

describe("the projects that name a vulnerability", () => {
  afterEach(cleanup);

  it("marks a suggestion with a color and a word, and leaves the choice to the reader", () => {
    const follow = vi.fn();
    render(<TraceProjects projects={[project("a/one", { answers: 2, suggested: true }), project("b/two")]} follow={follow} />);
    expect(screen.getAllByText("Suggested")).toHaveLength(1);
    expect(screen.getAllByRole("listitem").map((row) => row.dataset["suggested"])).toEqual(["true", undefined]);
    expect(follow).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Follow b/two" }));
    expect(follow.mock.calls).toEqual([["b/two"]]);
  });

  it("keeps the followed project in sight and shows the rest on request", () => {
    const many = Array.from({ length: 12 }, (_, n) => project(`a/p${n}`));
    render(<TraceProjects projects={[...many, project("z/chosen", { followed: true })]} follow={vi.fn()} />);
    expect(screen.getAllByRole("listitem")).toHaveLength(8);
    expect(screen.getByText("Followed")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Follow z/chosen" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Show all 13 projects" }));
    expect(screen.getAllByRole("listitem")).toHaveLength(13);
  });

  it("says in words what is visible", () => {
    expect(projectFacts(project("a/one", { flag: true, issues: 2, answers: 1, pulls: 3, merged: 1 }))).toEqual(["a program kept a security flag", "2 issues with 1 answer", "3 pull requests, 1 merged"]);
    expect(projectFacts(project("a/one", { many: true }))).toEqual(["1 issue, no answers", "a list of many vulnerabilities"]);
  });

  it("stands in the export without the text of others", () => {
    const trace = agentTraceSchema.parse(JSON.parse(readFileSync("src/test/fixtures/agent-trace-projects.json", "utf8")));
    const [first] = trace.projects;
    const table = traceToMarkdown(trace).split("## Public projects that name it")[1]?.split("## Timeline")[0] ?? "";
    expect(table).toContain("followed, suggested");
    expect(table).not.toContain(first?.title ?? "missing");
  });
});
