import { ArrowRight } from "lucide-react";
import { createFileRoute, Link, redirect } from "@tanstack/react-router";
import { z } from "zod";

import { HomeIntro } from "@/components/sil/HomeIntro";
import { HomeNews } from "@/components/sil/HomeNews";
import { HomeTraceSearch } from "@/components/sil/HomeTraceSearch";
import { Panel } from "@/components/sil/PageHero";
import { METHOD } from "@/data/method";
import { FUNCTIONS } from "@/lib/sil.places";

const TITLE = "Project SIL | Security news you may have missed";
const ABOUT = "Project SIL compares what public sources say about the same vulnerability and turns the differences into short security news: attacks, fixes that were not enough, and what to ask your team.";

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

function HomePage() {
  return (
    <div className="sil-home sil-home-compact">
      <HomeIntro />
      <div className="sil-front sil-work-start">
        <section className="sil-home-intro" aria-labelledby="sil-title">
          <h1 id="sil-title">Another day, another 300 CVEs.</h1>
          <p className="sil-home-lede"><strong className="font-semibold text-foreground">Project SIL compares what NVD, CISA, GitHub, Microsoft and others say about the same vulnerability.</strong> The differences become a short digest in everyday words: attacks, fixes that were not enough, and what to ask your team.</p>
          <HomeTraceSearch />
        </section>
        <HomeNews />
      </div>
      <nav className="sil-home-functions" aria-label="Functions">
        {FUNCTIONS.map((f) => (
          <Link key={f.to} to={f.to} className="panel"><span><span className="font-semibold">{f.label}</span><span className="block text-sm text-muted-foreground">{f.detail}</span></span><ArrowRight size={16} aria-hidden="true" /></Link>
        ))}
      </nav>
      <Panel id="method" title="How it finds the news" className="mt-4">
        <ol className="sil-method">
          {METHOD.map(([name, short]) => <li key={name}><h3 className="text-[15px] font-semibold">{name}</h3><p className="text-[15px] leading-relaxed">{short}</p></li>)}
        </ol>
        <p className="border-t pt-1"><Link to="/how-it-works" className="inline-flex min-h-11 items-center gap-1.5 text-sm font-medium underline underline-offset-4">How a check runs, step by step</Link></p>
      </Panel>
    </div>
  );
}
