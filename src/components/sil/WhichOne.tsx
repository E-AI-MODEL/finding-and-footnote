import { Link } from "@tanstack/react-router";

const PARTS = [
  { to: "/trace", name: "Signal Trace", when: "You know the record.", asks: "Do all sources still say the same about this vulnerability?", gives: "A result with each source, its date and its value." },
  { to: "/inquiry", name: "Discovery", when: "You do not know yet what to look for.", asks: "What changed in the last days that others may have missed?", gives: "A list of open questions, the most pressing first." },
  { to: "/agent-trace", name: "Agent Trace", when: "A rule for an AI agent changed.", asks: "What happened to that rule once the agent went to work?", gives: "A timeline: rule, start, control, action. From public documentation, a public repository or your own log." },
  { to: "/results", name: "Vault", when: "You have searched before.", asks: "What did I find, and what is it based on?", gives: "Your earlier results, kept on this device. Ask them a question and get the passages back." },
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
