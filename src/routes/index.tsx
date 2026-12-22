import { ArrowUpRight } from "lucide-react";
import { createFileRoute, Link, redirect } from "@tanstack/react-router";
import { z } from "zod";

import { CaseReader } from "@/components/sil/CaseReader";
import { CheckPicker } from "@/components/sil/CheckPicker";
import { TRACED } from "@/data/dossier";

const TITLE = "Project SIL | The security information chain";
const ABOUT = "Advisories, databases and alerts carry information people use to decide what to fix. Project SIL shows what arrives late, changes meaning or goes missing.";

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
      <div className="sil-hero-rail">
        <span>Security Information Loss</span>
        <Link to="/archive">Research cases <ArrowUpRight size={14} aria-hidden="true" /></Link>
      </div>
      <div className="sil-front">
        <section className="sil-home-intro" aria-labelledby="sil-title">
          <h1 id="sil-title">The security information chain</h1>
          <p className="sil-home-lede">Advisories, databases and alerts carry information people use to decide what to fix. Project SIL shows what arrives late, changes meaning or goes missing.</p>
          <div className="sil-home-actions">
            <CheckPicker />
            <Link to="/how-it-works" hash="dossier" className="sil-choice-action">Read the research <ArrowUpRight size={14} aria-hidden="true" /></Link>
          </div>
        </section>
        <div className="sil-front-case"><CaseReader /></div>
        <Link to="/how-it-works" search={{ case: TRACED.id }} className="sil-front-case-link">
          <span>
            <span className="sil-section-tag">Case {TRACED.id}</span>
            <strong>One deadline, three records</strong>
          </span>
          <ArrowUpRight size={16} aria-hidden="true" />
        </Link>
      </div>
    </div>
  );
}
