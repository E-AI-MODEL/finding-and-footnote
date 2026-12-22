import { createFileRoute, Link } from "@tanstack/react-router";

import { Disclosure } from "@/components/sil/Disclosure";
import { HandoffTrace } from "@/components/sil/HandoffTrace";
import { PageHero, Panel } from "@/components/sil/PageHero";
import { WhichOne } from "@/components/sil/WhichOne";
import { CHAIN, DOSSIER, FORMS, pdfPage } from "@/data/dossier";
import { manifest } from "@/lib/engine/manifest";

export const Route = createFileRoute("/how-it-works")({
  head: () => ({
    meta: [
      { title: "How it works | SIL Explorer" },
      { name: "description", content: "What Security Information Loss is, how SIL Explorer finds it and what it does not claim." },
    ],
  }),
  component: HowItWorks,
});

const STEPS = [
  ["Read", "The engine reads public sources at their own address and takes a fingerprint (SHA-256) of each file exactly as it came in."],
  ["Record", "Every value goes into a journal with its source, version date and place. Each line also holds the fingerprint of the line before it."],
  ["Compare", "Copies are compared with the source they come from. An arrow is only drawn when that hand-over is documented."],
  ["Ask", "What does not fit, or is not said, becomes a question with a next step. A gap is a result here, not an error."],
  ["Check", "The journal is replayed and every value in the report is compared with it. The page then checks the report once more. What does not match its evidence is left out, and the report says so."],
] as const;

const HANDOFF = [
  ["Keep the reference", "Keep the source record, its date and the exact field or instruction. Compare it with the version the recipient used, not only with the newest one you can find."],
  ["Name the difference", "Say whether the recipient had an older fact, another meaning or a missing instruction. Keep disagreements and software delivery apart until the evidence supports more."],
  ["Look at the outcome", "Mark what was observed, modelled or reported. When nobody saw a decision or an effect, leave it open."],
] as const;

const SECTIONS = [["lost", "What gets lost"], ["parts", "The four parts"], ["check", "How a check runs"], ["different", "What is different"], ["dossier", "Research dossier"], ["words", "Words"], ["limits", "Limits"], ["data", "Your data"]] as const;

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

const link = "font-medium underline underline-offset-4";

function Out({ href, children }: { href: string; children: string }) {
  return <a href={href} target="_blank" rel="noopener noreferrer" className={link}>{children}</a>;
}

function Forms({ loss }: { loss: boolean }) {
  return (
    <dl>
      {FORMS.filter((form) => form.loss === loss).map((form) => (
        <div key={form.id} className="grid gap-x-6 gap-y-0.5 border-t py-3 sm:grid-cols-[11rem_minmax(0,1fr)]">
          <dt className="text-[15px] font-semibold">{form.name}{form.short && <span className="block text-[13px] font-normal text-muted-foreground">{form.short}</span>}</dt>
          <dd className="text-[15px] leading-relaxed">{form.means} <span className="block text-sm text-muted-foreground">Case: <Out href={pdfPage(form.page)}>{form.case}</Out>, {form.about}</span></dd>
        </div>
      ))}
    </dl>
  );
}

function HowItWorks() {
  return (
    <div>
      <PageHero title="How it works">
        <p>Security Information Loss occurs when information changes, arrives late or is missing at the next step in the security chain.</p>
      </PageHero>
      <Disclosure label="On this page" className="sil-home-disclosure mx-auto mb-4 max-w-[56rem] border-y">
      <nav aria-label="On this page">
        <ul className="flex flex-wrap gap-x-5 text-sm">
          {SECTIONS.map(([id, name]) => <li key={id}><a href={`#${id}`} className="inline-flex min-h-9 items-center underline underline-offset-4 hover:text-brand">{name}</a></li>)}
        </ul>
      </nav>
      </Disclosure>
      <div className="page-panels [&>div]:scroll-mt-32">
        <div id="lost"><Panel id="what-title" title="What gets lost">
          <p className={`${text} mb-5`}>Security information travels. From a supplier to a database, from there to a scanner, a ticket or an agent. Each step can be correct and still drop something the next one needs. This is one documented case.</p>
          <HandoffTrace />
          <h3 className="mt-7 mb-2 text-[15px] font-semibold">Three forms of loss</h3>
          <Forms loss />
          <h3 className="mt-5 mb-2 text-[15px] font-semibold">Two things that look like it, and are not</h3>
          <Forms loss={false} />
          <p className={`${text} border-t pt-3 text-muted-foreground`}>The form says what kind of change a case is about. It does not say that loss was proven: each case in the dossier has its own evidence status. For AI agents the same question applies to a rule. A log that only says “blocked” does not tell the next person what that means for a running agent.</p>
          <Disclosure label="The chain: 17 functions in ten groups" className="plain mt-3">
            <div className="py-3">
              <p className={`${text} mb-4`}>The dossier groups 17 functions, from discovery to reassessment. The description of a vulnerability and its fix travel along separate routes and meet at the team that has to act. Organisations can combine, repeat or overlap them.</p>
              <div className="grid gap-5 sm:grid-cols-3">
                {CHAIN.map(({ route, groups }) => <div key={route}><p className="text-sm font-semibold">{route}</p><ul className="mt-1.5 space-y-1 text-sm leading-relaxed">{groups.map((group) => <li key={group} className="border-l-2 border-brand/40 pl-2.5">{group}</li>)}</ul></div>)}
              </div>
              <p className="mt-4 text-sm"><Out href={pdfPage(3)}>The chain in the dossier</Out></p>
            </div>
          </Disclosure>
        </Panel></div>
        <div id="parts"><Panel id="which-title" title="Which part do I need?"><WhichOne /></Panel></div>
        <div id="check"><Panel id="steps-title" title="How a check runs">
          <List rows={STEPS} />
          <div className={`${text} border-t pt-3`}>
            <p><span className="font-medium">What a fingerprint can show.</span> A changed line breaks the chain of the journal, and the check fails. That holds during the check: afterwards the journal is deleted and the report stays, with one SHA-256 over its comparisons and evidence. Someone who can rewrite a whole report can also work out a new number. To show later that a report is unchanged, keep that number somewhere else.</p>
            <p><span className="font-medium">What AI does.</span> No AI model writes a finding. In Deep search a model may only choose which open question to follow next.</p>
            <p><span className="font-medium">Look inside.</span> The research engine is <Out href={`https://github.com/${manifest.repository}/tree/${manifest.commit}`}>NGBSE, at one fixed version</Out>. The site itself is <Out href="https://github.com/E-AI-MODEL/finding-and-footnote">public as well</Out>. Every result can be exported with its evidence.</p>
          </div>
          <h3 className="mt-6 mb-2 text-[15px] font-semibold">Check a hand-over yourself</h3>
          <List rows={HANDOFF} />
        </Panel></div>
        <div id="different"><Panel id="different-title" title="What is different about it">
          <div className={text}>
            <p>Comparing vulnerability databases is not new, and neither is logging what an agent does. Most tools answer: am I vulnerable, or what did my agent do?</p>
            <p>SIL Explorer asks what happened to the information in between. It looks at the hand-over itself, and uses the same method for a due date that travels between databases and for a rule that travels to an agent.</p>
            <p>Two choices follow from that. What a source does not say is shown as clearly as what it does say. And a difference is not called a loss until the hand-over and the timing support it.</p>
          </div>
        </Panel></div>
        <div id="dossier"><Panel id="dossier-title" title="Research dossier" aside={`Version ${DOSSIER.version}`}>
          <div className={text}>
            <p>{DOSSIER.cases} case studies, one comparative study and one trace across two consumers, with evidence through 21 December 2026. Each finding names the hand-over, its sources and what stays unknown.</p>
            <p>The cases show that information loss can be documented at several points. They do not measure how often it happens and do not show that it caused a breach. The research was done by the makers of this site and has, as far as we know, not been repeated independently.</p>
          </div>
          <div className="mt-4 flex flex-wrap gap-2">
            {([[DOSSIER.pdf, "Dossier (PDF, 203 kB)"], [DOSSIER.json, "Data (JSON, 48 kB)"]] as const).map(([href, label]) => <a key={href} href={href} download className="inline-flex min-h-11 items-center rounded-lg border border-input bg-card px-4 text-sm font-medium hover:bg-accent">{label}</a>)}
          </div>
          <p className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-sm"><Out href={DOSSIER.pdf}>Read the PDF here</Out><Link to="/archive" className={link}>Browse the cases</Link><Out href={DOSSIER.register}>Register of all source IDs</Out><Out href={DOSSIER.recheck}>Recheck of 21 December</Out></p>
          <Disclosure label="Fingerprints of the files (SHA-256)" className="plain mt-2"><dl className="space-y-2 py-2 text-xs"><div><dt>PDF</dt><dd className="font-mono break-all">{DOSSIER.pdfSha256}</dd></div><div><dt>JSON</dt><dd className="font-mono break-all">{DOSSIER.jsonSha256}</dd></div></dl></Disclosure>
        </Panel></div>
        <div id="words"><Panel id="words-title" title="The words in a report"><List rows={WORDS} /></Panel></div>
        <div id="limits"><Panel id="limits-title" title="What it does not do">
          <ul className="max-w-2xl list-disc space-y-1.5 pl-5 text-[15px] leading-relaxed">
            <li>It does not scan your systems and does not tell you whether you are vulnerable.</li>
            <li>It does not know what a security team saw or did.</li>
            <li>It reads a fixed set of public sources. A search can miss what stands elsewhere.</li>
            <li>It never runs, opens or tests what it finds in a source.</li>
          </ul>
        </Panel></div>
        <div id="data"><Panel id="data-title" title="Where your data goes">
          <div className={text}>
            <p><span className="font-medium">On this device.</span> The research engine (written in Python) runs in your own browser, and results stay there. A log for Agent Trace is not stored and not sent anywhere.</p>
            <p><span className="font-medium">To the sources.</span> They receive the search itself, such as a CVE number or the name of a repository. A repository is only read after GitHub has said that it is public. A striking text in a source, for example a key, can be looked up on GitHub to see whether others have noticed it.</p>
            <p><span className="font-medium">To an AI model, only in Deep search.</span> It gets the short answer of the result, the CVE numbers, subjects and search words it is about, and at most ten possible next questions to choose from. It does not get the passages, your log or your other results. With only one, no model is asked.</p>
            <p><span className="font-medium">How long.</span> The 30 newest results stay for three days. A result you save stays until you undo that, and Discovery results are saved by themselves. To remove everything at once, clear the data of this site in your browser.</p>
            <p>You can open other pages while something runs. Closing or reloading the tab does stop it, because the work happens in that tab.</p>
          </div>
        </Panel></div>
      </div>
    </div>
  );
}
