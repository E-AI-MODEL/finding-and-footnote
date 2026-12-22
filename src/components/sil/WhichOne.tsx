import { Link } from "@tanstack/react-router";

import { WorkspaceFigure } from "@/components/sil/WorkspaceFigure";

const CHECKS = [
  {
    to: "/trace", name: "Signal Trace", id: "01",
    when: "You know the vulnerability",
    benefit: "Find which sources show the revised date, version or instruction and which still show an earlier one.",
  },
  {
    to: "/inquiry", name: "Discovery", id: "02",
    when: "You don’t have a starting record",
    benefit: "Turn a recent change into a question you can investigate. A lead is not a finding of information loss.",
  },
  {
    to: "/agent-trace", name: "Agent Trace", id: "03",
    when: "You want to check an agent rule",
    benefit: "Compare the rule with what the log records. If approval was required but there is no entry, the log cannot tell you whether it happened.",
  },
] as const;

type Check = (typeof CHECKS)[number];

export function WhichOne({ here }: { here?: Check["to"] | "/results" }) {
  return (
    <>
      <ol className="sil-check-list" aria-label="Ways to investigate">
        {CHECKS.map((check) => (
          <li key={check.to} className="sil-check-row">
            <div className="sil-check-copy">
              <p className="sil-check-kicker"><span aria-hidden="true">{check.id}</span>{check.when}</p>
              <h3 className="sil-check-name">
                {check.to === here ? check.name : (
                  <Link to={check.to}>{check.name}<span aria-hidden="true">→</span></Link>
                )}
              </h3>
              <p className="sil-check-description">{check.benefit}</p>
            </div>
            <WorkspaceFigure workspace={check.to} />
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
