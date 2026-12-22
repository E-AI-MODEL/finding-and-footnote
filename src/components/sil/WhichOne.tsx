import * as Accordion from "@radix-ui/react-accordion";
import { Link } from "@tanstack/react-router";
import { ChevronDown } from "lucide-react";

import { WorkspaceFigure } from "@/components/sil/WorkspaceFigure";

export const CHECKS = [
  {
    to: "/trace", name: "Signal Trace", id: "01",
    when: "Compare one vulnerability across sources", action: "Open Signal Trace",
    benefit: "See what is equal, what differs, what changed over time, and which source takes its data from which.",
  },
  {
    to: "/inquiry", name: "Discovery", id: "02",
    when: "Find recent changes", action: "Open Discovery",
    benefit: "Find changed references, descriptions and scores, with the questions they leave open. A lead is not a finding of information loss.",
  },
  {
    to: "/agent-trace", name: "Agent Trace", id: "03",
    when: "Follow a rule to an AI agent", action: "Open Agent Trace",
    benefit: "Compare a rule with what was recorded. If approval was required but there is no entry, the report shows the gap and does not guess.",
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
        <span><span className="font-semibold">Saved results</span><span className="block text-sm text-muted-foreground">Reports with their evidence</span></span>
        <span aria-hidden="true">→</span>
      </Link>
    </>
  );
}
