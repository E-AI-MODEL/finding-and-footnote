import { ArrowRight } from "lucide-react";
import { createFileRoute, Link, redirect } from "@tanstack/react-router";
import { useState } from "react";
import { z } from "zod";

import { HomeIntro } from "@/components/sil/HomeIntro";
import { HomeNews } from "@/components/sil/HomeNews";
import { HomeTraceSearch } from "@/components/sil/HomeTraceSearch";
import { FUNCTIONS } from "@/lib/sil.places";

const TITLE = "Project SIL | Security Information Loss";
const ABOUT = "Compare security sources to find changed and missing details. Search a product or vulnerability, or read the latest findings.";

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
    <div className="sil-home sil-home-editorial">
        <section className="sil-home-opening" aria-labelledby="sil-title">
          <p className="sil-section-tag">Security Information Loss</p>
          <h1 id="sil-title">SIL</h1>
          <p className="sil-home-lede">Compare security sources. Find changed and missing details.</p>
          <HomeTraceSearch query={query} setQuery={setQuery} />
        </section>
        <nav aria-label="Functions" className="sil-home-tools">
          {FUNCTIONS.map((f) => (
            <Link key={f.to} to={f.to}><span>{f.label}</span><ArrowRight size={14} aria-hidden="true" /></Link>
          ))}
        </nav>
      <HomeNews typed={query} />
      <div className="sil-home-footnotes">
        <HomeIntro />
        <Link to="/how-it-works" className="inline-flex min-h-11 items-center text-sm font-medium underline underline-offset-4">How it works</Link>
      </div>
    </div>
  );
}
