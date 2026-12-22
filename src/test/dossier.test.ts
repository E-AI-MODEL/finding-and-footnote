import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import { CHAIN, DOSSIER, FORMS, TRACED } from "@/data/dossier";
import { manifest } from "@/lib/engine/manifest";

const file = (path: string) => readFileSync(`public${path}`);
const hash = (path: string) => createHash("sha256").update(file(path)).digest("hex");
const checks = z.record(z.string(), z.object({ source_urls: z.array(z.string()), recomputed_from_captures: z.record(z.string(), z.unknown()) }));
const dossier = z.object({
  dossier_version: z.string(), evidence_cutoff_utc: z.string(), scope: z.object({ case_studies: z.number(), independent_replication: z.boolean(), confirmed_breach_claim: z.boolean() }),
  chain: z.object({ function_count: z.number(), diagram_groups: z.array(z.object({ label: z.string() })) }),
  loss_types: z.array(z.object({ id: z.string(), label: z.string(), definition: z.string(), class: z.string() })),
  findings: z.array(z.object({ id: z.string(), loss_type: z.string(), pdf_page: z.number(), source_ids: z.array(z.string()) })),
  added_sources: z.object({ sources: checks }),
}).parse(JSON.parse(file(DOSSIER.json).toString()));

describe("what the pages say about the dossier", () => {
  it("offers the published files, unchanged", () => {
    for (const [path, sha] of [[DOSSIER.pdf, DOSSIER.pdfSha256], [DOSSIER.json, DOSSIER.jsonSha256]] as const) {
      expect(hash(path)).toBe(sha);
      expect(manifest.history.find((f) => f.path.endsWith(path.split("/").at(-1) ?? "none"))?.sha256).toBe(sha);
    }
  });
  it("names its version, size and limits as the dossier does", () => {
    expect([dossier.dossier_version, dossier.evidence_cutoff_utc, dossier.scope.case_studies]).toEqual([DOSSIER.version, DOSSIER.evidenceThrough, DOSSIER.cases]);
    expect([dossier.scope.independent_replication, dossier.scope.confirmed_breach_claim]).toEqual([false, false]);
  });
  it("uses its definitions, and calls a loss only what the dossier calls one", () => {
    for (const form of FORMS) {
      const type = dossier.loss_types.find((t) => t.id === form.id);
      expect([type?.label, type?.definition, type?.class === "loss_form"]).toEqual([form.name, form.means, form.loss]);
      const found = dossier.findings.find((f) => f.id === form.case);
      expect(found?.loss_type).toBe(form.id);
      if (form.case !== TRACED.id) expect(found?.pdf_page).toBe(form.page);
    }
    expect(CHAIN.flatMap((c) => [...c.groups]).toSorted()).toEqual(dossier.chain.diagram_groups.map((g) => g.label).toSorted());
    expect(dossier.chain.function_count).toBe(17);
  });
  it("draws SIL-001 with the dates and addresses of the recheck", () => {
    const { sources } = dossier.added_sources;
    expect(sources["SRC-R50725104642-02"]?.recomputed_from_captures).toMatchObject({ due_date_at_parent: TRACED.before, due_date_at_commit: TRACED.after });
    for (const id of ["SRC-R50725104642-03", "SRC-R50725104642-04"]) expect(sources[id]?.recomputed_from_captures).toMatchObject({ state: "open", shows: TRACED.before, absent: TRACED.after });
    const cited = dossier.findings.find((f) => f.id === TRACED.id)?.source_ids ?? [];
    for (const [id, url] of TRACED.stages.flatMap((s) => [...s.links])) {
      expect(cited).toContain(id);
      if (sources[id]) expect(sources[id].source_urls).toContain(url);
    }
  });
});
