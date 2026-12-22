import * as Accordion from "@radix-ui/react-accordion";
import { Link } from "@tanstack/react-router";
import { ChevronDown } from "lucide-react";

import { WorkspaceFigure } from "@/components/sil/WorkspaceFigure";

export const CHECKS = [
  {
    to: "/trace", name: "Signal Trace", id: "01",
    when: "Check a known vulnerability", action: "Open Signal Trace",
    benefit: "Find which sources show the revised date, version or instruction and which still show an earlier one.",
  },
  {
    to: "/inquiry", name: "Discovery", id: "02",
    when: "Find a change worth checking", action: "Open Discovery",
    benefit: "Turn a recent change into a question you can investigate. A lead is not a finding of information loss.",
  },
  {
    to: "/agent-trace", name: "Agent Trace", id: "03",
    when: "Compare an agent rule with a log", action: "Open Agent Trace",
    benefit: "Compare the rule with what the log records. If approval was required but there is no entry, the log cannot tell you whether it happened.",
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
        <span><span className="font-semibold">Saved results</span><span className="block text-sm text-muted-foreground">Reopen a check or import a report</span></span>
        <span aria-hidden="true">→</span>
      </Link>
    </>
  );
}
