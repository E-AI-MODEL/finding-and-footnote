import { createFileRoute } from "@tanstack/react-router";

import { PageHero, Panel } from "@/components/sil/PageHero";
import { WhichOne } from "@/components/sil/WhichOne";

export const Route = createFileRoute("/how-it-works")({
  head: () => ({
    meta: [
      { title: "How it works | SIL Explorer" },
      { name: "description", content: "What Security Information Loss is, how SIL Explorer finds it and what it does not claim." },
    ],
  }),
  component: HowItWorks,
});

const LOSSES = [
  ["In time", "The source moves a due date forward. A copy keeps showing the old one, and a team plans by the copy."],
  ["In meaning", "A source says which versions are affected. In the copy the range is shorter or a condition is gone."],
  ["In instruction", "An administrator blocks a connector. The log only says “blocked”, so the next person cannot tell what that means for a running agent."],
] as const;

const STEPS = [
  ["Read", "The engine reads public sources at their own address and keeps the file as it was, with a fingerprint (SHA-256)."],
  ["Record", "Every value goes into a journal with its source, version date and place. A line in it cannot be changed unnoticed."],
  ["Compare", "Copies are compared with the source they come from. An arrow is only drawn when that hand-over is documented."],
  ["Ask", "What does not fit, or is not said, becomes a question with a next step. A gap is a result here, not an error."],
  ["Check", "The report is checked twice against the journal before you see it. What does not match its evidence is left out, and the report says so."],
] as const;

const WORDS = [
  ["Documented", "A publisher states it. That does not show that it happened."],
  ["Observed", "A log or a source holds it, with a time."],
  ["Not established", "It was not found, or this source cannot show it. That is never read as “it did not happen”."],
  ["Lead", "A reason to look further. Not proof of loss, an attack or a mistake."],
] as const;

function List({ rows }: { rows: readonly (readonly [string, string])[] }) {
  return (
    <dl>
      {rows.map(([name, text]) => (
        <div key={name} className="grid gap-x-6 gap-y-0.5 border-t py-3 sm:grid-cols-[8.5rem_minmax(0,1fr)]">
          <dt className="text-[15px] font-semibold">{name}</dt>
          <dd className="text-[15px] leading-relaxed">{text}</dd>
        </div>
      ))}
    </dl>
  );
}

const text = "max-w-2xl space-y-3 text-[15px] leading-relaxed";

function HowItWorks() {
  return (
    <div>
      <PageHero title="How it works">
        <p>SIL stands for Security Information Loss: something important was known, but it did not survive the next step.</p>
      </PageHero>
      <div className="page-panels">
        <Panel id="what-title" title="What gets lost">
          <p className={`${text} mb-3`}>Security information travels. From a supplier to a database, from there to a scanner, a ticket or an agent. Each step can be correct and still drop something the next one needs.</p>
          <List rows={LOSSES} />
        </Panel>
        <Panel id="which-title" title="Which part do I need?"><WhichOne /></Panel>
        <Panel id="steps-title" title="How a check runs">
          <List rows={STEPS} />
          <p className={`${text} border-t pt-3`}>No AI model writes a finding. In Deep search a model may only choose which open question to follow next.</p>
        </Panel>
        <Panel id="different-title" title="What is different about it">
          <div className={text}>
            <p>Comparing vulnerability databases is not new, and neither is logging what an agent does. Most tools answer: am I vulnerable, or what did my agent do?</p>
            <p>SIL Explorer asks what happened to the information in between. It looks at the hand-over itself, and uses the same method for a due date that travels between databases and for a rule that travels to an agent.</p>
            <p>Two choices follow from that. What a source does not say is shown as clearly as what it does say. And a difference is not called a loss until the hand-over and the timing support it.</p>
          </div>
        </Panel>
        <Panel id="words-title" title="The words in a report"><List rows={WORDS} /></Panel>
        <Panel id="limits-title" title="What it does not do">
          <ul className="max-w-2xl list-disc space-y-1.5 pl-5 text-[15px] leading-relaxed">
            <li>It does not scan your systems and does not tell you whether you are vulnerable.</li>
            <li>It does not know what a security team saw or did.</li>
            <li>It reads a fixed set of public sources. A search can miss what stands elsewhere.</li>
            <li>It never runs, opens or tests what it finds in a source.</li>
          </ul>
        </Panel>
        <Panel id="data-title" title="Where your data goes">
          <div className={text}>
            <p>The research engine (NGBSE, written in Python) runs in your own browser. Results stay on this device. A log for Agent Trace is not stored and not sent anywhere.</p>
            <p>The sources do receive the search itself, such as a CVE number or the name of a repository. A repository is only read after GitHub has said that it is public. A striking text in a source, for example a key, can be looked up on GitHub to see whether others have noticed it. Deep search sends the open questions of a result to an AI model.</p>
            <p>You can open other pages while something runs. Closing or reloading the tab does stop it, because the work happens in that tab.</p>
          </div>
        </Panel>
      </div>
    </div>
  );
}
