// Facts from SIL dossier 4.1 that the pages quote. dossier.test.ts compares them with the published files.
export const DOSSIER = {
  version: "4.1",
  evidenceThrough: "2026-12-21",
  pdf: "/dossier/Security_Information_Loss_v4.1_EN.pdf",
  json: "/dossier/Security_Information_Loss_v4.1_EN.json",
  pdfSha256: "e01f29e5ab5db0d70260b2017c1e3d63b557ae520001ccad2903f009d49d60f8",
  jsonSha256: "56190e16712c3e243f4b73b0e80c4cfc8a8127b9faaa483ae0383e457afee733",
  cases: 13,
  register: "https://github.com/E-AI-MODEL/NGBSE20.3/blob/313ed46e7ee1fb6c353c1d571dc5227467b2ed5c/experiments/sil-reproduction/Security-Information-Loss-evidence-v3.1.json",
  recheck: "https://github.com/E-AI-MODEL/NGBSE20.3/blob/e21dcca5efb2d0e6a69f1d67d16d1cb3a4e6d4c9/experiments/sil-reproduction/pilot/20261221T040143Z-ngbse/report.md",
} as const;

export const pdfPage = (page: number): string => `${DOSSIER.pdf}#page=${page}`;

/** SIL-001, one due date at three places. */
export const TRACED = {
  id: "SIL-001",
  record: "CVE-2026-86950",
  before: "2026-10-02",
  after: "2026-10-13",
  limit: "Two versions stayed visible at once. That does not show that the issues had to be updated, that anyone read them after the change, or that a team followed the old date.",
  stages: [
    { role: "Source", name: "CISA KEV", value: "2026-10-13", was: "2026-10-02", told: "CISA moved the due date on 8 October 2026.", links: [["SRC-R50725104642-02", "https://github.com/cisagov/kev-data/commit/be330da604b41a3b29c84b3f0a0122d6d2167417"]] },
    { role: "Published data", name: "VulnRadar", value: "2026-10-13", was: "2026-10-02", told: "Its data followed the same day.", links: [["SRC-J44", "https://github.com/RogoLabs/VulnRadar-Demo/blob/fd854348d42899c006b577d812af7ad10f00c0a8/data/vendors/apple.json"]] },
    { role: "Earlier output", name: "Two GitHub issues", value: "2026-10-02", was: null, told: "Published on 29 September. Still open with the old date on 21 December 2026.", links: [["SRC-R50725104642-03", "https://github.com/RogoLabs/VulnRadar-Demo/issues/251"], ["SRC-R50725104642-04", "https://github.com/silent1189/VulnRadar/issues/42"]] },
  ],
} as const;

/** The forms and the two related observations, each with one case. `loss` is false where the dossier says it is not a form of loss. */
export const FORMS = [
  { id: "temporal_loss", name: "Temporal loss", short: "In time", loss: true, means: "A relevant update is late or an older value remains in use.", case: "SIL-001", page: 6, about: "CISA KEV and earlier GitHub issues" },
  { id: "semantic_loss", name: "Semantic loss", short: "In meaning", loss: true, means: "A fact changes meaning, scope or applicability.", case: "SIL-003", page: 8, about: "Armeria, NVD and external research" },
  { id: "instruction_loss", name: "Instruction loss", short: "In instruction", loss: true, means: "A necessary step, condition or verification instruction is missing or changed.", case: "SIL-002", page: 8, about: "two instructions for Microsoft IIS" },
  { id: "representation_divergence", name: "Representation divergence", short: null, loss: false, means: "Two records disagree. The difference alone does not establish which record is correct.", case: "SIL-004", page: 9, about: "publications on Apache Log4j" },
  { id: "delivery_gap", name: "Delivery gap", short: null, loss: false, means: "An upstream fix exists, but it does not reach the relevant software or device.", case: "SIL-005", page: 8, about: "a Mali GPU fix and a device" },
] as const;

/** The 17 functions of the chain, by the group they have in the dossier. */
export const CHAIN = [
  { route: "Information route", groups: ["Discover, report and validate", "Register and publish", "Enrich and assess severity", "Distribute and ingest"] },
  { route: "Software route", groups: ["Develop and test the fix", "Release and deliver"] },
  { route: "Local action", groups: ["Match and assess", "Decide and coordinate", "Act", "Verify and reassess"] },
] as const;
