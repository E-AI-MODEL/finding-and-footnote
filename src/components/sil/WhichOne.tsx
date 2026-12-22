import { Link } from "@tanstack/react-router";

const CHECKS = [
  {
    to: "/trace", name: "Signal Trace",
    question: "Check a vulnerability you already know about",
    benefit: "Compare dates, affected versions or instructions across public records. Open the source behind each difference.",
    steps: ["Source update", "Later records"],
    diagramLabel: "Follow a source update into later records and check what each one shows.",
    dotted: false,
  },
  {
    to: "/inquiry", name: "Discovery",
    question: "Find a change worth checking",
    benefit: "Start without a CVE or a fixed question. Recent changes give you leads to investigate, not findings of information loss.",
    steps: ["Recent change", "Open question"],
    diagramLabel: "A recent change prompts a question; it does not establish a finding.",
    dotted: false,
  },
  {
    to: "/agent-trace", name: "Agent Trace",
    question: "Check an agent rule against recorded activity",
    benefit: "Compare the stated rule with what a log records about the start, checks and actions. A missing log entry does not prove that an action did not happen.",
    steps: ["Stated rule", "Recorded action"],
    diagramLabel: "A dotted connection marks where the evidence connecting a rule to an action may be missing.",
    dotted: true,
  },
] as const;

type Check = (typeof CHECKS)[number];

function CheckDiagram({ check }: { check: Check }) {
  return (
    <div role="img" aria-label={check.diagramLabel} className="sil-check-diagram">
      <span aria-hidden="true">{check.steps[0]}</span>
      <svg viewBox="0 0 36 14" className="sil-check-arrow" aria-hidden="true">
        <path d="M1 7h30" fill="none" stroke="currentColor" strokeDasharray={check.dotted ? "2 3" : undefined} />
        <path d="m27 3 5 4-5 4" fill="none" stroke="currentColor" />
        <circle cx="17" cy="7" r="2" fill="var(--dossier-red)" />
      </svg>
      <span aria-hidden="true">{check.steps[1]}</span>
    </div>
  );
}

export function WhichOne({ here }: { here?: Check["to"] | "/results" }) {
  return (
    <>
      <ol className="sil-check-list" aria-label="Ways to investigate">
        {CHECKS.map((check) => (
          <li key={check.to} className="sil-check-row">
            <h3 className="sil-check-name">
              {check.to === here ? check.name : (
                <Link to={check.to}>{check.name}<span aria-hidden="true"> →</span></Link>
              )}
            </h3>
            <CheckDiagram check={check} />
            <p className="sil-check-description"><strong>{check.question}.</strong> {check.benefit}</p>
          </li>
        ))}
      </ol>
      <div className="sil-saved-row">
        <h3>{here === "/results" ? "Saved results" : <Link to="/results">Saved results <span aria-hidden="true">→</span></Link>}</h3>
        <p>Reopen a check or import a report without asking the sources again.</p>
      </div>
    </>
  );
}
