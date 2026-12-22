import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { highAlerts, otherNuggets } from "@/lib/sil.alert";
import { findingToMarkdown } from "@/lib/sil.report";
import { findingSchema } from "@/lib/sil.schema";
import { groupComparisons } from "@/lib/sil.summary";

const raw = (name: string): Record<string, unknown> => JSON.parse(readFileSync(`src/test/fixtures/${name}.json`, "utf8"));

describe("longer reports", () => {
  it("accepts and exports more records and longer lists than before", () => {
    const finding = findingSchema.parse(raw("nugget"));
    const records = Array.from({ length: 60 }, (_, i) => `CVE-2030-${10_000 + i}`);
    const question = `Why were ${"“field name”, ".repeat(60)}of CVE-2030-10000 changed?`;
    const long = findingSchema.parse({ ...finding, scope: { ...finding.scope, examined_records: records }, open_questions: [{ text: question, record: "CVE-2030-10000", subject: null }] });
    const text = findingToMarkdown(long);
    expect(text).toContain("CVE-2030-10059");
    expect(text).toContain(question);
  });
  it("reports an e-mail address without a red alert", () => {
    const finding = findingSchema.parse(raw("nugget"));
    const first = finding.nuggets?.[0];
    if (!first) throw new Error("Missing nugget");
    const changed = findingSchema.parse({ ...finding, nuggets: [{ ...first, kind: "nugget_email", passage: "Contact jane.doe@corp.net" }] });
    expect([highAlerts(changed).length, otherNuggets(changed).length]).toEqual([0, 1]);
    expect(findingToMarkdown(changed)).toContain("jane.doe@corp.net");
  });
  it("lists an address that fills a data field, with its source", () => {
    const finding = findingSchema.parse(raw("nugget"));
    const first = finding.nuggets?.[0];
    if (!first) throw new Error("Missing nugget");
    const text = findingToMarkdown(findingSchema.parse({ ...finding, nuggets: [{ ...first, kind: "nugget_email", passage: "jane.doe@corp.net" }] }));
    expect(text).toContain("E-mail addresses in data fields");
    expect(text).toContain("- jane.doe@corp.net\n  - Source: ");
  });
  it("keeps scores of different CVSS versions out of the differences", () => {
    const finding = findingSchema.parse(raw("full-check"));
    const plain = finding.comparisons.find((c) => c.kind === "plain" || c.kind === "lineage");
    if (!plain) throw new Error("Missing comparison");
    const groups = groupComparisons([{ ...plain, kind: "plain", result: "not_directly_comparable" }]);
    expect([groups.other.length, groups.discrepancies.length]).toEqual([1, 0]);
  });
});
