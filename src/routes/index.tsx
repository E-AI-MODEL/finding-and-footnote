import { ArrowRight } from "lucide-react";
import { createFileRoute, Link, redirect } from "@tanstack/react-router";
import { z } from "zod";

import { HomeIntro } from "@/components/sil/HomeIntro";
import { HomeNews } from "@/components/sil/HomeNews";
import { HomeTraceSearch } from "@/components/sil/HomeTraceSearch";
import { FUNCTIONS } from "@/lib/sil.places";

const TITLE = "Project SIL | Security news you may have missed";
const ABOUT = "Project SIL shows what changed after a CVE was published: attacks, fixes that were not enough and sources that lag behind. And it follows any CVE from source to source.";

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
          <p className="sil-home-lede"><strong className="font-semibold text-foreground">Project SIL shows what you may have missed.</strong> NVD has one version. CISA has another. So do GitHub, Microsoft, and Red Hat. Get the news, or follow one CVE yourself.</p>
          <HomeTraceSearch />
        </section>
        <HomeNews />
      </div>
      <nav className="sil-home-functions" aria-label="Functions">
        {FUNCTIONS.map((f) => (
          <Link key={f.to} to={f.to} className="panel"><span><span className="font-semibold">{f.label}</span><span className="block text-sm text-muted-foreground">{f.detail}</span></span><ArrowRight size={16} aria-hidden="true" /></Link>
        ))}
      </nav>
    </div>
  );
}
