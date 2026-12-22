import { Link } from "@tanstack/react-router";

const PARTS = [
  { to: "/trace", name: "Signal Trace", when: "Start with a vulnerability or product.", asks: "Which details changed, and which versions do the sources show?", gives: "The values, dates and records behind each comparison." },
  { to: "/inquiry", name: "Discovery", when: "Start without a specific record.", asks: "What changed recently, and what still needs checking?", gives: "Open questions linked to the changes that prompted them." },
  { to: "/agent-trace", name: "Agent Trace", when: "Start with documentation, a repository or a log.", asks: "What rule was stated, and what activity was recorded?", gives: "A timeline that separates documented rules from observed activity." },
  { to: "/results", name: "Saved results", when: "Return to an earlier check.", asks: "What did the earlier checks find?", gives: "Open an earlier report or search the results saved on this device." },
] as const;

/** The four parts side by side, each by the question it answers. */
export function WhichOne({ here }: { here?: (typeof PARTS)[number]["to"] }) {
  return (
    <dl>
      {PARTS.map((p) => (
        <div key={p.to} className="grid gap-x-6 gap-y-0.5 border-t py-3 sm:grid-cols-[8.5rem_minmax(0,1fr)]">
          <dt className="text-[15px] font-semibold">{p.to === here ? p.name : <Link to={p.to} className="underline underline-offset-4">{p.name}</Link>}{p.to === here && <span className="block text-xs font-normal text-muted-foreground">You are here</span>}</dt>
          <dd className="text-[15px] leading-relaxed">{p.when} <span className="font-medium">{p.asks}</span> <span className="block text-sm text-muted-foreground">{p.gives}</span></dd>
        </div>
      ))}
    </dl>
  );
}
