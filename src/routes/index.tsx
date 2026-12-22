import { createFileRoute, Link, redirect } from "@tanstack/react-router";
import { z } from "zod";

import { HandoffTrace } from "@/components/sil/HandoffTrace";
import { Panel } from "@/components/sil/PageHero";
import { WhichOne } from "@/components/sil/WhichOne";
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
  { claim: "Every value in a result has a receipt.", basis: "Its source, version date and SHA-256 fingerprint. A comparison that does not match its receipt is left out, and the result says so.", check: "Trace Log4j and open the evidence", to: "/trace", q: "CVE-2021-44228" },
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
    <div>
      <header className="page-hero">
        <h1 className="max-w-[22ch] text-[1.875rem] leading-[1.15] font-semibold tracking-tight text-balance sm:text-[2.5rem]">The source was updated. Was your copy?</h1>
        <p className="mt-3 max-w-2xl text-base leading-relaxed text-muted-foreground sm:text-[17px]">Security information passes through databases, tools, tickets and AI agents. On the way a date goes stale, a condition drops out or a scope changes. We call that Security Information Loss. SIL Explorer shows where it can be seen.</p>
        <div className="mt-5 flex flex-wrap items-center gap-x-5 gap-y-2">
          <Link to="/trace" className="press inline-flex h-11 items-center rounded-lg bg-brand px-5 text-sm font-medium text-brand-foreground hover:bg-brand/90">Trace a vulnerability</Link>
          <Link to="/how-it-works" className={`inline-flex min-h-11 items-center text-sm ${link}`}>How it works</Link>
        </div>
      </header>
      <div className="page-panels">
        <Panel id="case-title" title="One due date, three places"><HandoffTrace /></Panel>
        <Panel id="which-title" title="What do you want to know?"><WhichOne /></Panel>
        <Panel id="claims-title" title="What we claim, and where to check it">
          <ul>
            {CLAIMS.map((row) => (
              <li key={row.claim} className="grid gap-x-8 gap-y-1 border-t py-3.5 sm:grid-cols-[minmax(0,1fr)_14rem]">
                <div>
                  <p className="text-[15px] font-semibold">{row.claim}</p>
                  <p className="mt-0.5 text-[15px] leading-relaxed text-muted-foreground">{row.basis}</p>
                </div>
                <p className="flex min-h-9 items-center text-sm sm:items-start sm:justify-end sm:text-right"><Check row={row} /></p>
              </li>
            ))}
          </ul>
        </Panel>
        <Panel id="not-title" title="What we do not claim">
          <ul className="max-w-2xl list-disc space-y-1.5 pl-5 text-[15px] leading-relaxed">{NOT_CLAIMED.map((line) => <li key={line}>{line}</li>)}</ul>
        </Panel>
      </div>
    </div>
  );
}
