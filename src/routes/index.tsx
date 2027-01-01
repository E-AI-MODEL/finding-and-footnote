import { ArrowRight, ScanSearch, Newspaper, Route as RouteIcon, Fingerprint } from "lucide-react";
import { createFileRoute, Link, redirect } from "@tanstack/react-router";
import { useState } from "react";
import { z } from "zod";

import { HomeIntro } from "@/components/sil/HomeIntro";
import { HomeNews } from "@/components/sil/HomeNews";
import { HomeTraceSearch } from "@/components/sil/HomeTraceSearch";
import { Disclosure } from "@/components/sil/Disclosure";
import { linkText } from "@/lib/sil.search";
import { FUNCTIONS } from "@/lib/sil.places";

const TITLE = "Project SIL | Security Information Loss";
const ABOUT = "Find security details that changed, disagree or were left out as information travels between sources. Discover changes, read recent findings or trace a vulnerability or agent.";
const TOOLS = [
  { ...FUNCTIONS[0], icon: ScanSearch, use: "Discover overlooked changes", outcome: "Compare sources and follow up on missing details." },
  { ...FUNCTIONS[1], icon: Newspaper, use: "Read recent findings", outcome: "Attacks, changed fixes and the sources behind them." },
  { ...FUNCTIONS[2], icon: RouteIcon, use: "Follow one vulnerability", outcome: "Compare severity, versions and changes across sources." },
  { ...FUNCTIONS[3], icon: Fingerprint, use: "Trace agent activity", outcome: "Inspect public project activity or your own log." },
] as const;
const SOURCES = ["CVE", "NVD", "CISA", "GitHub", "OSV", "EUVD", "Microsoft", "Red Hat", "Ubuntu", "SUSE"];

export const Route = createFileRoute("/")({
  // Signal Trace used to live here; an old address with a query still opens it.
  validateSearch: z.object({ q: linkText, theme: linkText }),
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
          <div className="sil-home-masthead"><h1 id="sil-title">SIL</h1><p className="sil-section-tag">Security<br />Information Loss</p></div>
          <p className="sil-home-lede">Security sources change. SIL finds the differences and missing details.</p>
          <HomeTraceSearch query={query} setQuery={setQuery} />
        </section>
        <nav aria-label="Functions" className="sil-home-tools">
          {TOOLS.map((f) => (
            <Link key={f.to} to={f.to} className="press"><span className="sil-home-tool-head"><f.icon size={18} strokeWidth={1.5} aria-hidden="true" /><span>{f.label}</span><ArrowRight size={14} aria-hidden="true" /></span><span className="sil-home-tool-use">{f.use}</span><span className="sil-home-tool-outcome">{f.outcome}</span></Link>
          ))}
        </nav>
      <section className="sil-home-source-section" aria-label="Research sources">
        <div className="sil-home-source-heading"><h2>Research sources</h2><span>Coverage varies by search</span></div>
        <ul className="sil-home-source-list" aria-label="Vulnerability sources">{SOURCES.map((name) => <li key={name}>{name}</li>)}</ul>
        <Disclosure label="Agent, detection & other sources">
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
