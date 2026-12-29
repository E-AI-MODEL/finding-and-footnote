import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

import { EffectView } from "@/components/sil/EffectView";
import { effectOf, effectRows, productText, type Effect } from "@/lib/sil.effect";

// The values of the real record CVE-2026-17615, as published on 23 December 2026.
const effect: Effect = {
  record: "CVE-2026-17615", says: "An attacker comes in over the network without an account and can then read data that is not theirs.", by: "Red Hat",
  kinds: [{ id: "CWE-22", name: "Path Traversal", can: ["run their own code or commands", "change files", "read files"], url: "https://cwe.mitre.org/data/definitions/22.html" }],
  products: ["Red Hat Build of Apache Camel", "Red Hat build of Keycloak", "Red Hat build of Quarkus", "Red Hat JBoss Enterprise Application Platform"], product_count: 4,
};
afterEach(cleanup);

describe("what can happen", () => {
  it("keeps what the record says apart from what the kind of weakness can do in general", () => {
    render(<EffectView effect={effect} />);
    expect(screen.getByText(effect.says ?? "").textContent).not.toMatch(/In general/);
    expect(screen.getByText(/^In general, this kind of weakness can let somebody run their own code or commands, change files or read files\./)).toBeTruthy();
    expect(screen.getByRole("link").getAttribute("href")).toBe("https://cwe.mitre.org/data/definitions/22.html");
  });
  it("tells two kinds of weakness in one sentence, with each effect once", () => {
    const [kind] = effect.kinds;
    if (!kind) throw new Error("no kind");
    expect(effectRows({ ...effect, kinds: [kind, { ...kind, id: "CWE-59", can: ["read files", "get past a protection"] }] })[0]?.[1]).toMatch(/ In general, these kinds of weakness can let somebody run their own code or commands, change files, read files or get past a protection\.$/);
  });
  it("names every affected product one tap away, and says how many there are", () => {
    render(<EffectView effect={effect} />);
    expect(productText(effect)).toBe("Red Hat Build of Apache Camel, Red Hat build of Keycloak, Red Hat build of Quarkus and 1 more");
    expect(document.querySelector("details p")?.textContent).toContain("JBoss");
    expect(productText({ ...effect, product_count: 30 }, 4)).toMatch(/ and 26 more$/);
  });
  it("gives nothing when the record gives nothing", () => {
    expect(effectRows(null)).toEqual([]);
    expect(effectOf({ effects: [effect] }, "CVE-2026-1")).toBeNull();
    expect(effectRows({ ...effect, products: [], product_count: 0 }).map(([label]) => label)).toEqual(["What can happen"]);
  });
});
