import { ArrowRight } from "lucide-react";
import { createFileRoute, Link, redirect } from "@tanstack/react-router";
import { useState } from "react";
import { z } from "zod";

import { HomeIntro } from "@/components/sil/HomeIntro";
import { HomeNews } from "@/components/sil/HomeNews";
import { HomeTraceSearch } from "@/components/sil/HomeTraceSearch";
import { Disclosure } from "@/components/sil/Disclosure";
import { FUNCTIONS } from "@/lib/sil.places";

const TITLE = "Project SIL | Security Information Loss";
const ABOUT = "Find security details that changed, disagree or were left out as information travels between sources. Discover changes, read recent findings or trace a vulnerability or agent.";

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
          <p className="sil-home-lede">Find what changed, disagrees or was left out as security information moves between sources.</p>
          <HomeTraceSearch query={query} setQuery={setQuery} />
        </section>
        <nav aria-label="Functions" className="sil-home-tools">
          {FUNCTIONS.map((f) => (
            <Link key={f.to} to={f.to}><span><span className="block">{f.label}</span><span className="mt-1 block text-xs font-normal leading-snug text-muted-foreground">{f.detail}</span></span><ArrowRight size={14} aria-hidden="true" /></Link>
          ))}
        </nav>
      <section className="mb-5" aria-label="Research sources">
        <p className="text-xs leading-relaxed text-muted-foreground"><span className="font-semibold text-foreground">Sources</span> · CVE · NVD · CISA · GitHub · OSV</p>
        <Disclosure label="All sources & coverage">
          <dl className="space-y-3 pb-1 text-sm leading-relaxed">
            <div><dt className="font-semibold">Vulnerabilities & advisories</dt><dd className="text-muted-foreground">CVE, NVD, CISA KEV & ICS, GitHub Security Advisories, OSV, EUVD, Microsoft MSRC, Red Hat, Ubuntu and SUSE.</dd></div>
            <div><dt className="font-semibold">Attack & detection metadata</dt><dd className="text-muted-foreground">CIRCL, Exploit-DB and Metasploit indexes; Anchore Grype data, Nuclei checks and detection-rule proposals.</dd></div>
            <div><dt className="font-semibold">Agent activity & documentation</dt><dd className="text-muted-foreground">Public GitHub projects, OpenAI Agents SDK, Claude Code, Gemini CLI, Grok Build, Microsoft Entra, GitHub Copilot, Mistral Vibe and the MCP draft specification.</dd></div>
          </dl>
          <p className="text-xs leading-relaxed text-muted-foreground">Sources depend on the function and your search. Each result shows what was read, when it was read and what could not be reached.</p>
        </Disclosure>
      </section>
      <HomeNews typed={query} />
      <div className="sil-home-footnotes">
        <HomeIntro />
        <Link to="/how-it-works" className="inline-flex min-h-11 items-center text-sm font-medium underline underline-offset-4">How it works</Link>
      </div>
    </div>
  );
}
