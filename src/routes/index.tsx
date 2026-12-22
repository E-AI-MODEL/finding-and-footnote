import { createFileRoute, Link, redirect } from "@tanstack/react-router";
import { z } from "zod";

import { HandoffTrace } from "@/components/sil/HandoffTrace";
import { Disclosure } from "@/components/sil/Disclosure";
import { WhichOne } from "@/components/sil/WhichOne";
import { DOSSIER } from "@/data/dossier";
import { manifest } from "@/lib/engine/manifest";

const TITLE = "Project SIL | Follow security information through the chain";
const ABOUT = "Project SIL follows security facts and instructions from advisories into databases, tools and alerts. See what the records establish and where the evidence stops.";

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
  { claim: "An update can reach one step and not appear in an earlier output.", basis: "In SIL-001, VulnRadar reflected CISA’s revised deadline. Two earlier GitHub issues still showed 2 October when we checked.", check: "Open the case", to: "/how-it-works", hash: "lost" },
  { claim: "Information loss can occur at different handoffs.", basis: `Dossier ${DOSSIER.version} documents ${DOSSIER.cases} case studies. Each case identifies its sources and says what the evidence establishes.`, check: "Read the dossier", to: "/how-it-works", hash: "dossier" },
  { claim: "See the source and date for each value.", basis: "Results show the source, version date and SHA-256 fingerprint. If a comparison fails verification, the report records that it was left out.", check: "Trace Log4j and open the evidence", to: "/trace", q: "CVE-2021-44228" },
  { claim: "AI does not write the findings.", basis: "In Deep search, a model can select a question from the engine’s list. It does not write the question, supply evidence or decide what the sources establish.", check: "Read the code", href: `${CODE}/deep-search.server.ts` },
  { claim: "The engine runs in your browser.", basis: "The site uses a fixed version of NGBSE and checks the fingerprint of each engine file before loading it.", check: `NGBSE at ${manifest.commit.slice(0, 7)}`, href: `https://github.com/${manifest.repository}/tree/${manifest.commit}` },
] as const;

const NOT_CLAIMED = [
  "How often information is lost. The cases document different kinds of handoff; they do not measure frequency.",
  "Whether anyone acted on an older value, or whether the loss led to a breach.",
  "Which source is right when the records only establish a disagreement.",
  "Whether the results hold up in an independent replication. We are not aware of one.",
] as const;

function Check({ row }: { row: (typeof CLAIMS)[number] }) {
  if ("href" in row) return <a href={row.href} target="_blank" rel="noopener noreferrer" className={link}>{row.check}</a>;
  return "q" in row ? <Link to={row.to} search={{ q: row.q }} className={link}>{row.check}</Link> : <Link to={row.to} hash={row.hash} className={link}>{row.check}</Link>;
}

function HomePage() {
  return (
    <div className="sil-home">
      <section className="sil-home-intro" aria-labelledby="sil-title">
        <h1 id="sil-title">Follow security information through the chain</h1>
        <p className="sil-home-lede">Project SIL follows the same fact or instruction from an advisory to the tools and alerts people use to act. See which records reflect an update and which still show older information.</p>
        <div className="sil-home-actions">
          <Link to="/how-it-works" hash="dossier" className="sil-primary-action">Read the research <span aria-hidden="true">→</span></Link>
          <a href="#check-options-title" className="sil-choice-action">Choose a check <span aria-hidden="true">↓</span></a>
        </div>
      </section>

      <section className="sil-home-case" aria-labelledby="case-title">
        <p className="sil-section-tag">From the research · SIL-001</p>
        <h2 id="case-title" className="mt-2 text-xl font-semibold sm:text-2xl">CISA revised the deadline. Two GitHub issues still showed the old date.</h2>
        <Disclosure label="Show the timeline and sources" className="sil-home-disclosure sil-case-reveal">
          <div className="pt-3"><HandoffTrace compact /></div>
        </Disclosure>
      </section>

      <section className="sil-home-checks" aria-labelledby="check-options-title">
        <p className="sil-section-tag">SIL Explorer</p>
        <h2 id="check-options-title" className="mt-2 text-xl font-semibold sm:text-2xl">Run your own check</h2>
        <p className="sil-check-intro">Choose what you want to check.</p>
        <WhichOne />
      </section>

      <section className="sil-home-more" aria-label="Verification and research limits">
        <Disclosure label="Sources and verification" className="sil-home-disclosure">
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
