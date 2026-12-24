import { Link } from "@tanstack/react-router";

import { GOLD_INTRO, goldKind, goldText, sideName, stepName, stepStatus } from "@/lib/sil.gold";
import type { Finding } from "@/lib/sil.schema";
import { Disclosure } from "./Disclosure";
import { Panel } from "./PageHero";

/** The golden nuggets of one run, or the plain statement that there are none and what came close. */
export function GoldView({ finding, research = false }: { finding: Pick<Finding, "gold" | "gold_scan">; research?: boolean }) {
  const scan = finding.gold_scan;
  if (!scan) return null;
  const rows = finding.gold ?? [];
  const none = goldText(finding);
  return (
    <Panel id="gold" title="Golden nuggets" aside={rows.length > 0 ? `${rows.length} found` : "None in this run"}>
      <p className="text-sm leading-relaxed text-muted-foreground">{none ?? GOLD_INTRO}</p>
      {rows.length > 0 && (
        <ul className="mt-4 space-y-4">
          {rows.map((n) => (
            <li key={n.id} className="rounded-lg border border-brand/40 p-4">
              <p className="text-xs text-muted-foreground">{goldKind(n)}</p>
              <p className="mt-1 text-base leading-snug font-semibold break-words">{n.title}</p>
              <p className="mt-1 text-sm leading-relaxed text-muted-foreground">{n.gap}</p>
              <ul className="mt-3 grid gap-2 sm:grid-cols-2">
                {n.sides.map((s) => (
                  <li key={`${s.observation}-${s.url}`} className="tile text-sm break-words">
                    <span className="block text-xs text-muted-foreground">{sideName(s)}</span>
                    <span className="block font-medium">{s.publisher}</span>
                    <span className="mt-1 block font-mono text-[13px]">{s.value}</span>
                    <a href={s.url} target="_blank" rel="noopener noreferrer" className="mt-1 inline-block underline underline-offset-2">
                      {s.version_at ? `Version of ${s.version_at.slice(0, 10)}` : "Open the source"}
                      <span className="sr-only"> (opens in a new window)</span>
                    </a>
                  </li>
                ))}
              </ul>
              <dl className="mt-3 space-y-2 text-sm leading-relaxed">
                {[["Why it matters", n.why], ["Does anyone know?", n.known], ["Another explanation", n.otherwise], ["Next step", n.next]].map(([label, value]) => (
                  <div key={label}><dt className="inline font-semibold">{label}{label?.endsWith("?") ? " " : ": "}</dt><dd className="inline">{value}</dd></div>
                ))}
              </dl>
              {research && <Link to="/trace" search={{ q: n.record }} className="mt-3 inline-flex min-h-10 items-center font-medium text-brand underline underline-offset-4">Research {n.record}</Link>}
              <Disclosure label="How the engine got here" className="mt-3 border-t pt-1 text-sm">
                <ol className="mt-1 space-y-2">
                  {n.trail.map((t) => (
                    <li key={t.id}>
                      <span className="font-medium">{stepName(t)}{stepName(t).endsWith("?") ? " " : ": "}</span>{t.text} <span className="text-muted-foreground">({stepStatus(t)})</span>
                      <span className="block font-mono text-xs break-all text-muted-foreground">{t.id}</span>
                    </li>
                  ))}
                </ol>
              </Disclosure>
            </li>
          ))}
        </ul>
      )}
      {scan.near.length > 0 && (
        <Disclosure label={`Gaps that miss a condition (${scan.near.length})`} className="mt-4 text-sm">
          <ul className="mt-1 space-y-2">
            {scan.near.map((n) => (
              <li key={n.title} className="break-words">{n.title} <span className="text-muted-foreground">{n.missing}</span></li>
            ))}
          </ul>
        </Disclosure>
      )}
    </Panel>
  );
}
