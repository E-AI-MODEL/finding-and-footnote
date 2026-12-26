import { useState } from "react";

import { readAge } from "@/lib/sil.age";

/** When the sources were read, with a warning when that is more than a day ago. */
export function ReadAt({ at, className = "" }: { at: string; className?: string }) {
  const [now] = useState(() => Date.now());
  const { read, old } = readAge(at, now);
  return (
    <div className={className}>
      <p className="text-xs text-muted-foreground">{read}</p>
      {old && <p role="status" className="mt-1 border-l-2 border-(--dossier-red) pl-3 text-sm leading-relaxed">{old}</p>}
    </div>
  );
}
