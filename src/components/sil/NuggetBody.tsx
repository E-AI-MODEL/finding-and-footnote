import { useState } from "react";

import { nuggetStatus, passageNote, type Nugget } from "@/lib/sil.alert";

const FOLD = 700;

/** The passage of a find with its status and every place it stands. A long passage is folded, never cut. */
export function NuggetBody({ nugget: n }: { nugget: Nugget }) {
  const [open, setOpen] = useState(false);
  const long = n.passage.length > FOLD;
  return (
    <div>
      <p className="text-sm"><span className="font-semibold">Status: </span>{nuggetStatus(n)}</p>
      <pre className="mt-2 max-h-[70vh] overflow-auto rounded-lg border bg-secondary p-3 font-mono text-[13px] break-all whitespace-pre-wrap">{long && !open ? `${n.passage.slice(0, FOLD)}…` : n.passage}</pre>
      {long && <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="min-h-11 text-sm font-medium underline underline-offset-4">{open ? "Show less" : `Show the whole passage (${n.passage.length} characters)`}</button>}
      {passageNote(n) && <p className="mt-1 text-xs text-muted-foreground">{passageNote(n)}</p>}
      <ul className="mt-2 space-y-1 text-sm">
        {n.places.map((p) => (
          <li key={`${p.url}${p.record}${p.sha256}`}>
            {[p.publisher, p.record, p.version_at ? `version of ${p.version_at}` : ""].filter(Boolean).join(", ")}{" "}
            {p.url ? <a href={p.url} target="_blank" rel="noopener noreferrer" className="font-medium text-brand underline underline-offset-2">Open the source<span className="sr-only"> (opens in a new window)</span></a> : "No link: this address is not on the source list."}
          </li>
        ))}
      </ul>
    </div>
  );
}
