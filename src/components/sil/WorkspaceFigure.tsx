import { RecordTrail } from "@/components/sil/RecordTrail";
import type { Trail } from "@/lib/sil.trail";

type Workspace = "/nuggets" | "/trace" | "/inquiry" | "/agent-trace";

/** What each workspace looks for, in the one drawing of this app. The first two are real cases. */
const EXAMPLE: Record<Workspace, Trail> = {
  "/nuggets": { note: "Real case: CVE-2026-34197. The first record does not name the later one.", records: [{ name: "First record", value: "Fixed in 6.2.3", state: "same" }, { name: "Later record", value: "6.2.3 affected", state: "differs" }, { name: "Fixed now", value: "6.2.6", state: "same" }] },
  "/trace": { note: "Case SIL-001, remediation deadline. The dotted line marks the mismatch, not a proven transfer.", records: [{ name: "CISA KEV", value: "13 Oct", state: "same" }, { name: "VulnRadar", value: "13 Oct", state: "same" }, { name: "GitHub issues", value: "2 Oct", state: "differs" }] },
  "/inquiry": { note: "Illustrative example: a revision, and the question it leaves open.", records: [{ name: "Earlier", value: "≤ 2.4", state: "same" }, { name: "Revised", value: "≤ 2.6", state: "differs" }, { name: "Next record", value: "Open question", state: "unseen" }] },
  "/agent-trace": { note: "Illustrative example. No log entry does not show that approval was missing.", records: [{ name: "Start", value: "In the log", state: "same" }, { name: "Approval", value: "No log entry", state: "unseen" }, { name: "Action", value: "In the log", state: "same" }] },
};

export function WorkspaceFigure({ workspace }: { workspace: Workspace }) {
  return <RecordTrail trail={EXAMPLE[workspace]} />;
}
