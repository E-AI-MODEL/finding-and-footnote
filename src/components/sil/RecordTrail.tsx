import type { ReactNode } from "react";

import type { Trail, TrailRecord } from "@/lib/sil.trail";

const STEP = 100;
const marked = (r: TrailRecord | undefined) => r !== undefined && r.state !== "same";

/** Records on a line, drawn the same everywhere. A solid line joins equal ones; a dotted red one leads to what differs or was not seen. */
export function TrailWire({ records, label }: { records: readonly TrailRecord[]; label: string }) {
  return (
    <svg viewBox={`0 0 ${records.length * STEP} 80`} className="sil-reader-wire" role="img" aria-label={label}>
      {records.slice(1).map((r, i) => {
        const broken = marked(r) || records[i]?.state === "unseen";
        return <path key={r.name} d={`M${i * STEP + 66} 39H${i * STEP + 134}`} className={`sil-reader-line ${broken ? "sil-reader-line-alt" : ""}`} />;
      })}
      {records.map((r, i) => (
        <g key={r.name} transform={`translate(${i * STEP + 50} 39)`} className={`sil-reader-symbol ${marked(r) ? "sil-reader-symbol-alt" : ""} ${r.state === "unseen" ? "sil-reader-symbol-open" : ""}`}>
          <rect x="-12" y="-16" width="24" height="32" rx="1" />
          {r.state === "unseen" ? <path d="M-4 0H4" /> : <><path d="M-7 -8H6M-7 -3H6M-7 2H2" /><circle cx="7" cy="10" r="2" /></>}
        </g>
      ))}
    </svg>
  );
}

/** The drawing with the name and value of each record below it, for inside a frame. */
export function Drawing({ records }: { records: readonly TrailRecord[] }) {
  const said = records.map((r) => `${r.name}: ${r.value}${r.state === "differs" ? " (differs)" : ""}`).join("; ");
  return (
    <div className="sil-drawing" data-count={records.length}>
      <TrailWire records={records} label={`${said}.`} />
      <div className="sil-trail-names" style={{ gridTemplateColumns: `repeat(${records.length}, minmax(0, 1fr))` }} aria-hidden="true">
        {records.map((r) => <span key={r.name} data-marked={marked(r) || undefined}>{r.name}<span className="sil-trail-value">{r.value}</span></span>)}
      </div>
    </div>
  );
}

/** The drawing with its frame, and one line that says what it shows. */
export function RecordTrail({ trail, children }: { trail: Trail; children?: ReactNode }) {
  return (
    <figure className="sil-case-reader sil-trail">
      <Drawing records={trail.records} />
      <figcaption>{trail.note}{children}</figcaption>
    </figure>
  );
}
