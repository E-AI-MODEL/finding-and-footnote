import { exportAudit } from "./AuditDetails";
import { ChevronDown, Copy, FileCheck2, MessagesSquare, Send, type LucideIcon } from "lucide-react";

import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { copyText, deliverFile } from "@/lib/sil.actions";
import { findingForAssistant, handoffName } from "@/lib/sil.handoff";
import { copySummary, findingToMarkdown, reportName } from "@/lib/sil.report";
import type { Finding, ReportEngine } from "@/lib/sil.schema";

const item = "h-auto min-h-11 rounded-xl px-3 py-2";
const file = (text: string, name: string) => void deliverFile(new Blob([text], { type: "text/markdown;charset=utf-8" }), name);

type Choice = { title: string; hint: string; icon: LucideIcon; run: () => void };
/** Every way to take a result along, named after what it is good for. The menu and the page show the same list. */
export function exportChoices(finding: Finding, id: string, engine?: ReportEngine | null, imported = false): Choice[] {
  return [
    { title: "Send it to a colleague", icon: Send, hint: "A readable report (.md) for a mail, a ticket, GitHub or Notion.", run: () => file(findingToMarkdown(finding, engine), `${reportName(finding, id)}.md`) },
    { title: "Continue with your AI assistant", icon: MessagesSquare, hint: "A file (.md) for ChatGPT, Claude or another assistant. It explains the report and first asks what you need.", run: () => file(findingForAssistant(finding, engine), handoffName(finding, id)) },
    { title: "Keep the evidence", icon: FileCheck2, hint: "All data of this one result with checksums (.json), to check or prove something later. You can open it here again.", run: () => void exportAudit(finding, id, engine) },
    { title: "Copy a short summary", icon: Copy, hint: "A few lines with the sources, for a chat.", run: () => void copyText(copySummary(finding, imported), "Summary copied") },
  ];
}

/** The same choices at the top of a result, for someone who scrolled past them or comes back later. */
export function ExportMenu({ finding, id, onAgain, engine, imported = false }: { finding: Finding; engine?: ReportEngine | null | undefined; id: string; onAgain: (() => void) | null; imported?: boolean }) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger className="press inline-flex h-9 cursor-pointer items-center gap-1.5 rounded-lg bg-primary px-3.5 text-[13px] font-medium text-primary-foreground hover:bg-primary/90">
        Export
        <ChevronDown className="size-4" aria-hidden="true" />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-80 max-w-[calc(100vw-2rem)] rounded-2xl p-1.5">
        {exportChoices(finding, id, engine, imported).map((c) => (
          <DropdownMenuItem key={c.title} className={item} onSelect={c.run}>
            <span>{c.title}<span className="block text-xs text-muted-foreground">{c.hint}</span></span>
          </DropdownMenuItem>
        ))}
        <DropdownMenuSeparator />
        <DropdownMenuItem className={item} onSelect={() => void copyText(`${window.location.origin}/result/${id}`, "Link copied. It only works in this browser.")}>
          <span>Copy link<span className="block text-xs text-muted-foreground">Works in this browser only</span></span>
        </DropdownMenuItem>
        {onAgain && <DropdownMenuItem className={item} onSelect={onAgain}>Run this check again</DropdownMenuItem>}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
