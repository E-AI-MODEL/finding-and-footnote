import { createFileRoute, Link, redirect } from "@tanstack/react-router";
import { z } from "zod";

import { HandoffTrace } from "@/components/sil/HandoffTrace";
import { Disclosure } from "@/components/sil/Disclosure";
import { DOSSIER } from "@/data/dossier";
import { manifest } from "@/lib/engine/manifest";

const TITLE = "SIL Explorer: what gets lost between security sources";
const ABOUT = "A source can be right while the copy you work from is old. SIL Explorer compares public security sources and shows what changed, where it stopped and what stays unknown.";

export const Route = createFileRoute("/")({
  // Signal Trace used to live here; an old address with a query still opens it.
  validateSearch: z.object({ q: z.string().optional(), theme: z.string().optional() }),
  beforeLoad: ({ search }) => { if (search.q !== undefined || search.theme !== undefined) throw redirect({ to: "/trace", search, replace: true }); },
  head: () => ({
    meta: [
      { title: TITLE }, { name: "description", content: ABOUT }, { property: "og:title", content: TITLE }, { property: "og:description", content: ABOUT },
      { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" },
    ],
  }),
  component: HomePage,
});

const link = "font-medium underline underline-offset-4";
const CODE = "https://github.com/E-AI-MODEL/finding-and-footnote/blob/main/src/lib";

/** What the site claims. Each line says what it rests on and gives the place to check it. */
const CLAIMS = [
  { claim: "A copy can keep an old value after the source changed it.", basis: "Seen in SIL-001: two issues still showed 2 October, months after CISA moved the date.", check: "Open the case", to: "/how-it-works", hash: "lost" },
  { claim: "It can happen at more than one point in the chain.", basis: `Dossier ${DOSSIER.version} holds ${DOSSIER.cases} case studies. Some were tested or rechecked, others are reports by third parties. Each case says which.`, check: "Read the dossier", to: "/how-it-works", hash: "dossier" },
  { claim: "See the source and date for each value.", basis: "Results show the source, version date and SHA-256 fingerprint. If a comparison fails verification, the report records that it was left out.", check: "Trace Log4j and open the evidence", to: "/trace", q: "CVE-2021-44228" },
  { claim: "No AI model writes a finding.", basis: "In Deep search a model may pick the next question from a list. It returns the number of one item on that list, and nothing it writes reaches a result.", check: "Read the code", href: `${CODE}/deep-search.server.ts` },
  { claim: "The research engine is open, and yours to inspect.", basis: "It runs in your browser from one fixed version. A file with another fingerprint is refused.", check: `NGBSE at ${manifest.commit.slice(0, 7)}`, href: `https://github.com/${manifest.repository}/tree/${manifest.commit}` },
] as const;

const NOT_CLAIMED = [
  "How often information gets lost. The cases were chosen to look at different hand-overs, not to count them.",
  "That a loss led to a breach, or that a team acted on an old value.",
  "Which source is right when two sources differ.",
  "That others have repeated the research. As far as we know, no independent party has.",
] as const;

function Check({ row }: { row: (typeof CLAIMS)[number] }) {
  if ("href" in row) return <a href={row.href} target="_blank" rel="noopener noreferrer" className={link}>{row.check}</a>;
  return "q" in row ? <Link to={row.to} search={{ q: row.q }} className={link}>{row.check}</Link> : <Link to={row.to} hash={row.hash} className={link}>{row.check}</Link>;
}

function HomePage() {
  return (
    <div className="sil-home">
      <section className="sil-home-intro" aria-labelledby="sil-title">
        <h1 id="sil-title">Security Information Loss</h1>
        <p className="sil-home-lede">Find where security information changes, arrives late or goes missing between a source and the tools that use it.</p>
        <Link to="/trace" className="sil-primary-action">Trace a vulnerability <span aria-hidden="true">→</span></Link>
      </section>

      <section className="sil-home-case" aria-labelledby="case-title">
        <p className="sil-section-tag">From the research · SIL-001</p>
        <h2 id="case-title" className="mt-2 text-xl font-semibold sm:text-2xl">CISA moved the deadline. Two alerts kept the old date.</h2>
        <div className="mt-5 sm:mt-6"><HandoffTrace compact /></div>
      </section>

      <section className="sil-home-more" aria-label="Research and evidence">
        <Link to="/how-it-works" hash="dossier" className="sil-home-resource">Read the research dossier <span aria-hidden="true">→</span></Link>
        <Disclosure label="How results are verified" className="sil-home-disclosure">
          <ul>
            {CLAIMS.map((row) => (
              <li key={row.claim} className="border-t py-3 text-sm leading-relaxed">
                <p className="font-semibold">{row.claim}</p>
                <p className="mt-1 text-muted-foreground">{row.basis}</p>
                <p className="mt-1"><Check row={row} /></p>
              </li>
            ))}
          </ul>
        </Disclosure>
        <Disclosure label="What the research does not establish" className="sil-home-disclosure">
          <ul className="space-y-2 pb-4 pl-5 text-sm leading-relaxed list-disc">{NOT_CLAIMED.map((line) => <li key={line}>{line}</li>)}</ul>
        </Disclosure>
      </section>
    </div>
  );
}
