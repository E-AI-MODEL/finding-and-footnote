import { Link } from "@tanstack/react-router";

const CHECKS = [
  {
    to: "/trace", name: "Signal Trace", id: "01",
    when: "You know the vulnerability",
    benefit: "Find which sources show the revised date, version or instruction and which still show an earlier one.",
    example: "From case SIL-001",
  },
  {
    to: "/inquiry", name: "Discovery", id: "02",
    when: "You don’t have a starting record",
    benefit: "Turn a recent change into a question you can investigate. A lead is not a finding of information loss.",
    example: "Illustrative example",
  },
  {
    to: "/agent-trace", name: "Agent Trace", id: "03",
    when: "You want to check an agent rule",
    benefit: "Compare the stated rule with the event log. See what it records and where it cannot answer you.",
    example: "Illustrative example",
  },
] as const;

type Check = (typeof CHECKS)[number];

function Connector({ dotted = false }: { dotted?: boolean }) {
  return (
    <svg viewBox="0 0 34 14" className="sil-example-connector" aria-hidden="true">
      <path d="M1 7h28m-5-4 5 4-5 4" strokeDasharray={dotted ? "2 2" : undefined} />
    </svg>
  );
}

function CheckDiagram({ check }: { check: Check }) {
  return (
    <figure className="sil-workspace-example">
      <figcaption>{check.example}</figcaption>
      {check.to === "/trace" ? (
        <div className="sil-example-track">
          <div className="sil-example-record">
            <span>CISA KEV</span><strong>13 October</strong><small>Revised date</small>
          </div>
          <Connector dotted />
          <div className="sil-example-record" data-accent="true">
            <span>GitHub issues</span><strong>2 October</strong><small>Earlier date</small>
          </div>
        </div>
      ) : check.to === "/inquiry" ? (
        <div className="sil-example-track">
          <div className="sil-example-record">
            <span>Affected versions</span><strong><del>Up to 2.4</del><br />Up to 2.6</strong>
          </div>
          <Connector />
          <div className="sil-example-record" data-accent="true">
            <span>Open question</span><strong>Which records now show 2.6?</strong>
          </div>
        </div>
      ) : (
        <>
          <div className="sil-example-track">
            <div className="sil-example-record">
              <span>Policy</span><strong>Approval required</strong>
            </div>
            <Connector dotted />
            <div className="sil-example-record">
              <span>Event log</span><strong>Action recorded</strong>
            </div>
          </div>
          <p className="sil-example-gap">No approval entry in this log</p>
        </>
      )}
    </figure>
  );
}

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
            <CheckDiagram check={check} />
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
