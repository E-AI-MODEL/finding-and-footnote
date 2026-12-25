import { RecordTrail } from "@/components/sil/RecordTrail";
import type { Trail } from "@/lib/sil.trail";

type Workspace = "/trace" | "/inquiry" | "/agent-trace";

/** What each workspace looks for, in the one drawing of this app. Only the first is a real case. */
const EXAMPLE: Record<Workspace, Trail> = {
  "/trace": { note: "Case SIL-001, remediation deadline. The dotted line marks the mismatch, not a proven transfer.", records: [{ name: "CISA KEV", value: "13 Oct", state: "same" }, { name: "VulnRadar", value: "13 Oct", state: "same" }, { name: "GitHub issues", value: "2 Oct", state: "differs" }] },
  "/inquiry": { note: "Illustrative example: a revision, and the question it leaves open.", records: [{ name: "Earlier", value: "≤ 2.4", state: "same" }, { name: "Revised", value: "≤ 2.6", state: "differs" }, { name: "Next record", value: "Open question", state: "unseen" }] },
  "/agent-trace": { note: "Illustrative example. No log entry does not show that approval was missing.", records: [{ name: "Start", value: "In the log", state: "same" }, { name: "Approval", value: "No log entry", state: "unseen" }, { name: "Action", value: "In the log", state: "same" }] },
};

export function WorkspaceFigure({ workspace }: { workspace: Workspace }) {
  return <RecordTrail trail={EXAMPLE[workspace]} />;
}
