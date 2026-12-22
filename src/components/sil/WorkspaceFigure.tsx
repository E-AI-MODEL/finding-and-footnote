type Workspace = "/trace" | "/inquiry" | "/agent-trace";

function Paper({ x, y = 10, marked = false }: { x: number; y?: number; marked?: boolean }) {
  return (
    <g transform={`translate(${x} ${y})`}>
      <path d="M1 0h19l7 7v28H1a1 1 0 0 1-1-1V1a1 1 0 0 1 1-1ZM20 0v7h7" className="sil-figure-ink" />
      <path d="M6 12h15M6 17h15M6 22h11" className="sil-figure-ink sil-figure-light" />
      {marked ? <path d="M6 27h13" className="sil-figure-red sil-figure-dots" /> : <path d="M6 27h8" className="sil-figure-ink sil-figure-light" />}
    </g>
  );
}

function TraceFigure() {
  return (
    <svg viewBox="0 0 292 86" role="img" aria-label="CISA KEV and VulnRadar showed 13 October. The earlier GitHub issues still showed 2 October. The dotted segment marks the mismatch, not a proven transfer.">
      <Paper x={28} />
      <Paper x={132} />
      <Paper x={236} marked />
      <path d="M63 27h61m-5-3 5 3-5 3" className="sil-figure-ink" />
      <path d="M167 27h61" className="sil-figure-red sil-figure-dots" />
      <circle cx="197.5" cy="27" r="1.55" className="sil-figure-point" />
      <text x="41.5" y="61">CISA KEV</text>
      <text x="145.5" y="61">VulnRadar</text>
      <text x="249.5" y="61">GitHub issues</text>
      <text className="sil-figure-value" x="41.5" y="78">13 Oct</text>
      <text className="sil-figure-value" x="145.5" y="78">13 Oct</text>
      <text className="sil-figure-value" x="249.5" y="78">2 Oct</text>
    </svg>
  );
}

function DiscoveryFigure() {
  return (
    <svg viewBox="0 0 292 86" role="img" aria-label="An illustrative revision changes the affected version limit from 2.4 to 2.6. It prompts an open question about the later records.">
      <Paper x={42} />
      <Paper x={132} marked />
      <path d="M79 27h43m-5-3 5 3-5 3" className="sil-figure-ink" />
      <path d="M169 27h55" className="sil-figure-red sil-figure-dots" />
      <circle cx="196" cy="27" r="1.55" className="sil-figure-point" />
      <circle cx="243" cy="27" r="11" className="sil-figure-ink" />
      <text x="243" y="31" className="sil-figure-question">?</text>
      <text x="55.5" y="61">Earlier</text>
      <text x="145.5" y="61">Revised</text>
      <text x="243" y="61">Question</text>
      <text className="sil-figure-value" x="55.5" y="78">≤ 2.4</text>
      <text className="sil-figure-value" x="145.5" y="78">≤ 2.6</text>
    </svg>
  );
}

function AgentFigure() {
  return (
    <svg viewBox="0 0 292 86" role="img" aria-label="In this illustrative timeline, the log records a start and an action. There is no approval entry between them. The gap says nothing about whether approval actually took place.">
      <path d="M37 33h73m72 0h73" className="sil-figure-ink" />
      <path d="M110 33h72" className="sil-figure-red sil-figure-dots" />
      <circle cx="37" cy="33" r="3" className="sil-figure-neutral-point" />
      <circle cx="146" cy="33" r="4.25" className="sil-figure-red sil-figure-hole" />
      <circle cx="255" cy="33" r="3" className="sil-figure-neutral-point" />
      <text x="37" y="60">Start</text>
      <text x="146" y="60">Approval</text>
      <text x="255" y="60">Action</text>
      <text className="sil-figure-value" x="146" y="77">No log entry</text>
    </svg>
  );
}

export function WorkspaceFigure({ workspace }: { workspace: Workspace }) {
  return (
    <figure className="sil-workspace-example">
      {workspace === "/trace" ? <TraceFigure /> : workspace === "/inquiry" ? <DiscoveryFigure /> : <AgentFigure />}
      <figcaption>{workspace === "/trace" ? "Case SIL-001 · Remediation deadline" : "Illustrative example"}</figcaption>
    </figure>
  );
}
