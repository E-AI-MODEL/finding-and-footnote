import { exportAudit } from "./AuditDetails";
import { Bot, Braces, Download, FileText, Link2, RotateCw } from "lucide-react";

import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { copyText, deliverFile } from "@/lib/sil.actions";
import { findingForAssistant, handoffName } from "@/lib/sil.handoff";
import { findingToMarkdown, reportName } from "@/lib/sil.report";
import type { Finding, ReportEngine } from "@/lib/sil.schema";

const item = "h-auto min-h-11 rounded-xl px-3 py-2";

/** Everything that leaves a result, at the top of the page: the full report, the complete data and the link. */
export function ExportMenu({ finding, id, onAgain, engine }: { finding: Finding; engine?: ReportEngine | null | undefined; id: string; onAgain: (() => void) | null }) {
  const name = reportName(finding, id);
  return (
    <DropdownMenu>
      <DropdownMenuTrigger className="press inline-flex h-9 cursor-pointer items-center gap-1.5 rounded-lg bg-primary px-3.5 text-[13px] font-medium text-primary-foreground hover:bg-primary/90">
        <Download className="size-4" aria-hidden="true" />
        Export
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="min-w-72 rounded-2xl p-1.5">
        <DropdownMenuLabel className="px-3 text-xs font-medium text-muted-foreground">Result export (see audit completeness)</DropdownMenuLabel>
        <DropdownMenuItem className={item} onSelect={() => void deliverFile(new Blob([findingToMarkdown(finding, engine)], { type: "text/markdown;charset=utf-8" }), `${name}.md`)}>
          <FileText aria-hidden="true" />
          <span>
            Markdown (.md)
            <span className="block text-xs text-muted-foreground">Readable report for Jira, GitHub or Notion</span>
          </span>
        </DropdownMenuItem>
        <DropdownMenuItem className={item} onSelect={() => void deliverFile(new Blob([findingForAssistant(finding, engine)], { type: "text/markdown;charset=utf-8" }), handoffName(finding, id))}>
          <Bot aria-hidden="true" />
          <span>
            For your AI assistant (.md)
            <span className="block text-xs text-muted-foreground">The report plus how to read it. The assistant first asks what you need</span>
          </span>
        </DropdownMenuItem>
        <DropdownMenuItem className={item} onSelect={() => void exportAudit(finding, id, engine)}>
          <Braces aria-hidden="true" />
          <span>
            JSON (.json)
            <span className="block text-xs text-muted-foreground">Raw audit bundle with hashes, commits and timestamps</span>
          </span>
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuItem className={item} onSelect={() => void copyText(`${window.location.origin}/result/${id}`, "Link copied. It only works in this browser.")}>
          <Link2 aria-hidden="true" />
          <span>
            Copy link
            <span className="block text-xs text-muted-foreground">Works in this browser only</span>
          </span>
        </DropdownMenuItem>
        {onAgain && (
          <>
            <DropdownMenuSeparator />
            <DropdownMenuItem className={item} onSelect={onAgain}>
              <RotateCw aria-hidden="true" />
              Run this check again
            </DropdownMenuItem>
          </>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
