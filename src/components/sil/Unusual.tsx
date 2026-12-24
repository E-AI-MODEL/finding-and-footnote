import { isBareAddress, placeText } from "@/lib/sil.alert";
import type { Finding } from "@/lib/sil.schema";
import { NuggetBody } from "./NuggetBody";

/** Every passage of unusual text with its status, and the bare addresses in one list. */
export function Unusual({ finding }: { finding: Finding }) {
  if (!finding.nuggets) return null;
  return (
    <>
      <ul className="space-y-4">
        {finding.nuggets.filter((n) => !isBareAddress(n)).map((n) => (
          <li key={n.question} className="rounded-lg border border-input/70 p-4">
            <p className="text-base leading-snug font-medium break-words">{n.question}</p>
            <div className="mt-3"><NuggetBody nugget={n} /></div>
            <dl className="mt-3 grid gap-2 text-sm leading-relaxed sm:grid-cols-3">
              {[["Are we the only ones?", n.others], ["Why it matters", n.why], ["Harmless if", `${n.harmless}.`]].map(([label, value]) => (
                <div key={label} className="tile"><dt className="font-medium">{label}</dt><dd className="mt-1 text-muted-foreground">{value}</dd></div>
              ))}
            </dl>
            <p className="mt-3 text-sm leading-relaxed"><span className="font-semibold">Next step: </span>{n.next}</p>
          </li>
        ))}
      </ul>
      {finding.nuggets.some(isBareAddress) && (
        <details className="mt-4 rounded-lg border border-input/70 p-4 text-sm">
          <summary className="min-h-6 cursor-pointer font-medium">E-mail addresses in data fields ({finding.nuggets.filter(isBareAddress).length})</summary>
          <p className="mt-2 text-muted-foreground">Such as the author of a commit or the source of a record. Not searched for elsewhere.</p>
          <ul className="mt-3 space-y-2">
            {finding.nuggets.filter(isBareAddress).map((n) => (
              <li key={n.question} className="break-words">
                <span className="font-mono">{n.passage.trim()}</span>
                <ul className="text-muted-foreground">{n.places.map((p) => <li key={`${p.sha256}-${p.url}`} className="break-all">{placeText(p)}</li>)}</ul>
              </li>
            ))}
          </ul>
        </details>
      )}
    </>
  );
}
