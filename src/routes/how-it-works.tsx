import { ArrowUpRight } from "lucide-react";
import { createFileRoute, Link } from "@tanstack/react-router";

import { CaseReader } from "@/components/sil/CaseReader";
import { Disclosure } from "@/components/sil/Disclosure";
import { HandoffTrace } from "@/components/sil/HandoffTrace";
import { PageHero, Panel } from "@/components/sil/PageHero";
import { WhichOne } from "@/components/sil/WhichOne";
import { CHANGES } from "@/data/changes";
import { METHOD } from "@/data/method";
import { DISAGREE, ORDER } from "@/data/rules";
import { CHAIN, DOSSIER, FORMS, pdfPage, TRACED } from "@/data/dossier";
import { manifest } from "@/lib/engine/manifest";
import { formatMoment } from "@/lib/sil.format";

export const Route = createFileRoute("/how-it-works")({
  validateSearch: (search): { case?: typeof TRACED.id } => search["case"] === TRACED.id ? { case: TRACED.id } : {},
  head: ({ match }) => ({
    meta: [
      { title: match.search.case ? "One deadline, three records | Project SIL" : "How it works | SIL Explorer" },
      { name: "description", content: "How Project SIL tracks security information through the chain and separates documented loss from a difference between sources." },
    ],
  }),
  component: HowItWorks,
});

const STEPS = [
  ["Read", "The engine reads public sources at their own address and takes a fingerprint (SHA-256) of each file exactly as it came in."],
  ["Record", "Every value goes into a journal with its source, version date and place. Each line also holds the fingerprint of the line before it."],
  ["Compare", "Compare the same field or instruction across dated records. Draw a handoff only when the evidence links the two records."],
  ["Ask", "Turn a missing detail or an unexplained difference into a question that another source can answer."],
  ["Check", "The journal is replayed and every value in the report is compared with it. The page then checks the report once more. What does not match its evidence is left out, and the report says so."],
] as const;

const HANDOFF = [
  ["Keep the reference", "Keep the source record, its date and the exact field or instruction. Compare it with the version the recipient used, not only with the newest one you can find."],
  ["Name the difference", "Say whether the recipient had an older fact, another meaning or a missing instruction. Keep disagreements and software delivery apart until the evidence supports more."],
  ["Look at the outcome", "Separate what a record shows from what someone reports or models. If the decision or outcome is not in the evidence, say so."],
] as const;

const SECTIONS = [["lost", "What gets lost"], ["parts", "The four parts"], ["check", "How a check runs"], ["current", "How current it is"], ["different", "How it reasons"], ["disagree", "When sources disagree"], ["dossier", "Research dossier"], ["words", "Words"], ["limits", "Limits"], ["data", "Your data"], ["changes", "What changed on this site"]] as const;

const WORDS = [
  ["Documented", "A published source states it. That is not the same as observing it happen."],
  ["Observed", "A dated source or log records it."],
  ["Not established", "The records checked do not establish it. That does not mean it did not happen."],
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

function CasePage() {
  return (
    <article className="sil-case-page">
      <nav className="sil-case-nav" aria-label="Research navigation">
        <Link to="/" className="sil-choice-action"><span aria-hidden="true">←</span> Project SIL</Link>
        <Link to="/archive" className="sil-choice-action">All research cases <ArrowUpRight size={14} aria-hidden="true" /></Link>
      </nav>
      <header className="sil-case-title">
        <p className="sil-section-tag">{TRACED.id} · {TRACED.record}</p>
        <h1>One deadline, three records.</h1>
        <p>CISA moved the deadline from 2 to 13 October. VulnRadar showed the revision that day. Two GitHub issues published before the change still showed 2 October when checked in December.</p>
      </header>
      <CaseReader full />
      <section className="sil-case-limit" aria-labelledby="sil-case-limit">
        <h2 id="sil-case-limit">What the comparison shows</h2>
        <p>{TRACED.limit}</p>
      </section>
    </article>
  );
}

function HowItWorks() {
  const { case: selected } = Route.useSearch();
  if (selected === TRACED.id) return <CasePage />;
  return (
    <div>
      <PageHero title="How it works">
        <p>Security info gets passed along, and things fall off. An update shows up late. A condition disappears. A fix never gets mentioned. That’s Security Information Loss, or SIL. We follow the info and show you where it happened.</p>
      </PageHero>
      <Disclosure label="On this page" className="panel mx-auto mb-5 max-w-[56rem]">
      <nav aria-label="On this page">
        <ul className="flex flex-wrap gap-x-5 text-sm">
          {SECTIONS.map(([id, name]) => <li key={id}><a href={`#${id}`} className="inline-flex min-h-9 items-center underline underline-offset-4 hover:text-brand">{name}</a></li>)}
        </ul>
      </nav>
      </Disclosure>
      <div className="page-panels [&>div]:scroll-mt-32">
        <div id="lost"><Panel id="what-title" title="What gets lost">
          <p className={`${text} mb-5`}>Follow the same fact across the records that carry it. A provider can publish a correction and a database can pick it up, while an earlier alert still shows the old value. The case below traces one such update.</p>
          <HandoffTrace />
          <h3 className="mt-7 mb-2 text-[15px] font-semibold">Three forms of loss</h3>
          <Forms loss />
          <h3 className="mt-5 mb-2 text-[15px] font-semibold">Two related observations</h3>
          <Forms loss={false} />
          <p className={`${text} border-t pt-3 text-muted-foreground`}>A category names what the case examines. It does not prove that loss occurred. For an agent, a log entry such as “blocked” may record a decision without showing what happened to work that had already started.</p>
          <Disclosure label="The chain: 17 functions in ten groups" className="mt-3">
            <div className="py-3">
              <p className={`${text} mb-4`}>The dossier groups 17 functions, from discovery to reassessment. One route carries information about the vulnerability. The other delivers the fix. Both matter to the team that has to act; an accurate advisory does not show that the fix reached a system.</p>
              <div className="grid gap-5 sm:grid-cols-3">
                {CHAIN.map(({ route, groups }) => <div key={route}><p className="text-sm font-semibold">{route}</p><ul className="mt-1.5 space-y-1 text-sm leading-relaxed">{groups.map((group) => <li key={group} className="border-l-2 border-brand/40 pl-2.5">{group}</li>)}</ul></div>)}
              </div>
              <p className="mt-4 text-sm"><Out href={pdfPage(3)}>The chain in the dossier</Out></p>
            </div>
          </Disclosure>
        </Panel></div>
        <div id="parts"><Panel id="which-title" title="Choose a check or open a report"><WhichOne /></Panel></div>
        <div id="check"><Panel id="steps-title" title="How a check runs">
          <List rows={STEPS} />
          <div className={`${text} border-t pt-3`}>
            <p><span className="font-medium">What a fingerprint can show.</span> A changed line breaks the chain of the journal, and the check fails. That holds during the check: afterwards the journal is deleted (only that of your last Discovery stays, for its open questions) and the report stays, with one SHA-256 over its comparisons and evidence. Someone who can rewrite a whole report can also work out a new number. To show later that a report is unchanged, keep that number somewhere else.</p>
            <p><span className="font-medium">What AI does.</span> No AI model writes a finding. In Deep search a model may only choose which open question to follow next.</p>
            <p><span className="font-medium">Look inside.</span> The research engine is <Out href={`https://github.com/${manifest.repository}/tree/${manifest.commit}`}>NGBSE, at one fixed version</Out>. The site itself is <Out href="https://github.com/E-AI-MODEL/finding-and-footnote">public as well</Out>. Every result can be exported with its evidence.</p>
          </div>
          <h3 className="mt-6 mb-2 text-[15px] font-semibold">Check a hand-over yourself</h3>
          <List rows={HANDOFF} />
        </Panel></div>
        <div id="current"><Panel id="current-title" title="How current it is">
          <div className={text}>
            <p>Project SIL keeps no copy of the CVE data. Every check asks the sources again at that moment, so a result is as current as the sources are. A source or browser may give the same answer again for a few minutes. The time of reading stands with every result, in UTC.</p>
            <p>A result that you kept does not change along. After a day it says how old it is, and one tap reads everything again.</p>
            <p>Two things have a fixed version: <Out href={`https://github.com/${manifest.repository}/tree/${manifest.commit}`}>the research engine</Out>, and the list that explains what a product is (25 December 2026). Changes to the site itself stand under <a href="#changes" className={link}>What changed on this site</a>.</p>
          </div>
        </Panel></div>
        <div id="different"><Panel id="different-title" title="How it reasons">
          <List rows={METHOD.map(([name, short, more]) => [name, `${short} ${more}`] as const)} />
          <p className={`${text} border-t pt-3`}>Place it next to your scanner. The scanner knows what runs on your systems; Project SIL knows what the sources say about it today, and what they said before. The digest under Nuggets puts that in words for a colleague or a manager.</p>
        </Panel></div>
        <div id="disagree"><Panel id="disagree-title" title="When sources disagree">
          <List rows={DISAGREE} />
          <p className={`${text} border-t pt-3`}><span className="font-medium">The order of the news.</span> {ORDER.map((o, i) => `${i + 1}. ${o}`).join("; ")}. Software on your list moves up, on your device only.</p>
        </Panel></div>
        <div id="dossier"><Panel id="dossier-title" title="Research dossier" aside={`Version ${DOSSIER.version}`}>
          <div className={text}>
            <p>{DOSSIER.cases} case studies, one comparative study and one trace across two consumers, with evidence through 21 December 2026. Each case names the records checked, the relevant step in the chain and what the evidence does not establish.</p>
            <p>The cases show that information loss can be documented at several points in the chain. They do not measure its frequency or establish that it caused a breach. The research was done by the makers of this site and has, as far as we know, not been repeated independently.</p>
          </div>
          <div className="mt-4 flex flex-wrap gap-2">
            {([[DOSSIER.pdf, "Dossier (PDF, 203 kB)"], [DOSSIER.json, "Data (JSON, 48 kB)"]] as const).map(([href, label]) => <a key={href} href={href} download className="inline-flex min-h-11 items-center rounded-lg border border-input bg-card px-4 text-sm font-medium hover:bg-accent">{label}</a>)}
          </div>
          <p className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-sm"><Out href={DOSSIER.pdf}>Read the PDF here</Out><Link to="/archive" className={link}>Browse the cases</Link><Out href={DOSSIER.register}>Register of all source IDs</Out><Out href={DOSSIER.recheck}>Recheck of 21 December</Out></p>
          <Disclosure label="Fingerprints of the files (SHA-256)" className="mt-2"><dl className="space-y-2 py-2 text-xs"><div><dt>PDF</dt><dd className="font-mono break-all">{DOSSIER.pdfSha256}</dd></div><div><dt>JSON</dt><dd className="font-mono break-all">{DOSSIER.jsonSha256}</dd></div></dl></Disclosure>
        </Panel></div>
        <div id="words"><Panel id="words-title" title="The words in a report"><List rows={WORDS} /></Panel></div>
        <div id="limits"><Panel id="limits-title" title="Limits">
          <ul className="max-w-2xl list-disc space-y-1.5 pl-5 text-[15px] leading-relaxed">
            <li>Your own systems stay out of view. Whether you are affected is for you to check, with the versions in the record.</li>
            <li>What a security team saw or did is not in public sources.</li>
            <li>It reads a fixed set of public sources. A search can miss what stands elsewhere.</li>
            <li>What it finds in a source is read as text and never run.</li>
          </ul>
        </Panel></div>
        <div id="data"><Panel id="data-title" title="Where your data goes">
          <div className={text}>
            <p><span className="font-medium">On this device.</span> The research engine (written in Python) runs in your own browser, and results stay there. A log for Agent Trace is not stored and not sent anywhere.</p>
            <p><span className="font-medium">What you use.</span> The list under Remember, with your versions and packages, is stored in this browser only. A file that you open there is read on your device and not kept. It is compared with the news on your device, is not sent anywhere and is not part of a report. Another browser or phone does not know it.</p>
            <p><span className="font-medium">To the sources.</span> They receive the search itself, such as a CVE number or the name of a repository. A repository is only read after GitHub has said that it is public. Some follow-up searches send text from a source to GitHub. Source text can contain sensitive information.</p>
            <p><span className="font-medium">To an AI model, only in Deep search.</span> It gets the short answer of the result, the CVE numbers, subjects and search words it is about, and at most ten possible next questions to choose from. Counts show remaining searches, the state of copies and how many earlier checks could not run for that record. It does not get the passages, your log or your other results. With only one, no model is asked.</p>
            <p><span className="font-medium">How long.</span> A single CVE in Signal Trace or Nuggets can revisit open questions from the last Discovery on this device. Only Discovery replaces those questions. The 30 newest results stay for three days. A result you save stays until you undo that, and Discovery results are saved by themselves. The questions your last Discovery left open also stay, until the next one replaces them or you choose “Start without them”. To remove everything at once, clear the data of this site in your browser.</p>
            <p>You can open other pages while something runs. Closing or reloading the tab does stop it, because the work happens in that tab.</p>
          </div>
        </Panel></div>
        <div id="changes"><Panel id="changes-title" title="What changed on this site">
          <dl>
            {CHANGES.map(([day, what]) => (
              <div key={what} className="grid gap-x-6 gap-y-0.5 border-t py-3 sm:grid-cols-[11rem_minmax(0,1fr)]">
                <dt className="text-[15px] font-semibold">{formatMoment(day)}</dt>
                <dd className="text-[15px] leading-relaxed">{what}</dd>
              </div>
            ))}
          </dl>
          <p className="border-t pt-3 text-sm"><Out href="https://github.com/E-AI-MODEL/finding-and-footnote/pulls?q=is%3Apr+is%3Amerged">Every change, with its reason and tests</Out></p>
        </Panel></div>
      </div>
    </div>
  );
}
