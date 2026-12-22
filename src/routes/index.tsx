import { ArrowUpRight } from "lucide-react";
import { createFileRoute, Link, redirect } from "@tanstack/react-router";
import { z } from "zod";

import { CaseReader } from "@/components/sil/CaseReader";
import { HomeIntro } from "@/components/sil/HomeIntro";
import { HomeTraceSearch } from "@/components/sil/HomeTraceSearch";
import { TRACED } from "@/data/dossier";

const TITLE = "Project SIL | Follow a CVE from source to source";
const ABOUT = "Project SIL follows a CVE from source to source. See where the records differ, what got left behind, and how long it's been sitting there.";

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
          <p className="sil-home-lede">NVD has one version. CISA has another. So do GitHub, Microsoft, and Red Hat. Which link in the chain are you looking at?</p>
          <p className="sil-home-lede"><strong className="font-semibold text-foreground">Project SIL follows a CVE from source to source.</strong> See where the records differ, what got left behind, and how long it’s been sitting there.</p>
          <HomeTraceSearch />
          <nav className="sil-front-tools" aria-label="Other ways to use Project SIL">
            <Link to="/trace" hash="sil-recent-suggestions">Recent CVEs <ArrowUpRight size={13} aria-hidden="true" /></Link>
            <Link to="/inquiry">Find changes <ArrowUpRight size={13} aria-hidden="true" /></Link>
            <Link to="/agent-trace">Check agent rules <ArrowUpRight size={13} aria-hidden="true" /></Link>
          </nav>
        </section>
        <div className="sil-front-case"><CaseReader /></div>
        <Link to="/how-it-works" search={{ case: TRACED.id }} className="sil-front-case-link sil-front-case-sample">
          <span>
            <span className="sil-section-tag">Case {TRACED.id} · Open the evidence</span>
            <strong>CISA moved the deadline. Two alerts didn’t.</strong>
          </span>
          <ArrowUpRight size={16} aria-hidden="true" />
        </Link>
      </div>
    </div>
  );
}
