import { ArrowRight } from "lucide-react";
import { createFileRoute, Link, redirect } from "@tanstack/react-router";
import { useState } from "react";
import { z } from "zod";

import { HomeIntro } from "@/components/sil/HomeIntro";
import { HomeNews } from "@/components/sil/HomeNews";
import { HomeTraceSearch } from "@/components/sil/HomeTraceSearch";
import { Panel } from "@/components/sil/PageHero";
import { FUNCTIONS } from "@/lib/sil.places";

const TITLE = "Project SIL | Is something you use being attacked?";
const ABOUT = "Read which products are being attacked and which fixes were not enough, in plain words. Or look up a product you use. Free, no account.";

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
  const [query, setQuery] = useState("");
  return (
    <div className="sil-home sil-home-compact">
      <div className="sil-front sil-work-start">
        <section className="sil-home-intro" aria-labelledby="sil-title">
          <h1 id="sil-title">Is something you use being attacked?</h1>
          <p className="sil-home-lede">Read the latest security news in plain words, or look up a product.</p>
          <HomeTraceSearch query={query} setQuery={setQuery} />
        </section>
        <HomeNews typed={query} />
      </div>
      <Panel id="more" title="More you can do">
        <nav aria-label="Functions" className="sil-home-functions">
          {FUNCTIONS.map((f) => (
            <Link key={f.to} to={f.to}><span><span className="font-semibold">{f.label}</span><span className="block text-sm text-muted-foreground">{f.detail}</span></span><ArrowRight size={16} aria-hidden="true" /></Link>
          ))}
        </nav>
      </Panel>
      <div className="mt-3 flex flex-wrap items-center gap-x-6">
        <HomeIntro />
        <Link to="/how-it-works" className="inline-flex min-h-11 items-center text-sm font-medium underline underline-offset-4">How it works</Link>
      </div>
    </div>
  );
}
