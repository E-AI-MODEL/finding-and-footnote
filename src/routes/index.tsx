import { ArrowUpRight } from "lucide-react";
import { createFileRoute, Link, redirect } from "@tanstack/react-router";
import { z } from "zod";

import { CaseReader } from "@/components/sil/CaseReader";
import { HomeIntro } from "@/components/sil/HomeIntro";
import { HomeTraceSearch } from "@/components/sil/HomeTraceSearch";
import { TRACED } from "@/data/dossier";

const TITLE = "Project SIL | Forensic reports on vulnerability data";
const ABOUT = "Most tools combine sources or scan systems. Project SIL reports what recently changed in vulnerability data, where each value is documented to come from, and the evidence for it.";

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
          <h1 id="sil-title">Forensic reports almost nobody else makes</h1>
          <p className="sil-home-lede">{ABOUT}</p>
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
            <strong>The correction that stopped halfway</strong>
            <span className="sil-front-case-values">The source moved on. Two alerts did not.</span>
          </span>
          <ArrowUpRight size={16} aria-hidden="true" />
        </Link>
      </div>
    </div>
  );
}
