import * as Accordion from "@radix-ui/react-accordion";
import { Link } from "@tanstack/react-router";
import { ChevronDown } from "lucide-react";

import { WorkspaceFigure } from "@/components/sil/WorkspaceFigure";

export const CHECKS = [
  {
    to: "/inquiry", name: "Discovery", id: "01",
    when: "Search deeper: what changed, and what is still open", action: "Open Discovery",
    benefit: "Catch the edits nobody announced, and the questions they leave open. Each lead is a place to start.",
  },
  {
    to: "/nuggets", name: "Nuggets", id: "02",
    when: "Security news in everyday words, with a digest to pass on", action: "Open Nuggets",
    benefit: "Attacks that a record mentions, fixes that turned out not to be enough, and critical flaws in products that were attacked before. Each with what to do and what to ask your team.",
  },
  {
    to: "/trace", name: "Signal Trace", id: "03",
    when: "Follow a CVE or product from source to source", action: "Open Signal Trace",
    benefit: "See who says what, side by side: what matches, what doesn’t, and what’s still out of date.",
  },
  {
    to: "/agent-trace", name: "Agent Trace", id: "04",
    when: "Check agent actions against rules, logs and public records", action: "Open Agent Trace",
    benefit: "See if a rule made it all the way to what the agent did. No log entry for the approval? You’ll see the gap.",
  },
] as const;

export function WhichOne() {
  return (
    <>
      <Accordion.Root type="single" collapsible aria-label="Ways to investigate">
        {CHECKS.map((check) => (
          <Accordion.Item key={check.to} value={check.to} className="sil-choice">
            <Accordion.Header asChild>
              <h3>
                <Accordion.Trigger className="sil-choice-trigger">
                  <span className="sil-choice-index" aria-hidden="true">{check.id}</span>
                  <span className="sil-choice-label">
                    <span className="font-semibold">{check.name}</span>
                    <span className="text-sm text-muted-foreground">{check.when}</span>
                  </span>
                  <ChevronDown className="sil-choice-icon size-4" aria-hidden="true" />
                </Accordion.Trigger>
              </h3>
            </Accordion.Header>
            <Accordion.Content className="sil-choice-content">
              <div className="sil-choice-detail">
                <div>
                  <p className="sil-check-description">{check.benefit}</p>
                  <Link to={check.to} className="sil-choice-action">
                    {check.action} <span aria-hidden="true">→</span>
                  </Link>
                </div>
                <WorkspaceFigure workspace={check.to} />
              </div>
            </Accordion.Content>
          </Accordion.Item>
        ))}
      </Accordion.Root>
      <Link to="/results" className="sil-saved-link">
        <span><span className="font-semibold">Saved results</span><span className="block text-sm text-muted-foreground">Open, export or import a report</span></span>
        <span aria-hidden="true">→</span>
      </Link>
    </>
  );
}
