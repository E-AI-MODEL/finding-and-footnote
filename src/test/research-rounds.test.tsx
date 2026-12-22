import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ResearchRounds } from "@/components/sil/ResearchRounds";

describe("research round presentation", () => {
  it("shows preparation without falsely marking a round active", () => {
    render(<ResearchRounds round={0} />);
    expect(screen.getByText("Preparing research · up to 3 rounds")).toBeInTheDocument();
    expect(screen.getAllByRole("listitem").every(item => !item.hasAttribute("aria-current"))).toBe(true);
  });

  it.each([1, 2, 3])("identifies the native current round %i without promising three completed rounds", round => {
    render(<ResearchRounds round={round} />);
    expect(screen.getByText(`Research round ${round} of up to 3`)).toBeInTheDocument();
    const items = within(screen.getByRole("list", { name: "Research rounds" })).getAllByRole("listitem");
    expect(items.filter(item => item.getAttribute("aria-current") === "step")).toEqual([items[round - 1]]);
  });
});
