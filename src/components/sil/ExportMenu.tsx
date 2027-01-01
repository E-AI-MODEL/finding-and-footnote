import { exportAudit } from "./AuditDetails";
import { Copy, FileCheck2, Image, Link2, MessagesSquare, Send } from "lucide-react";

import { copyText, deliverFile } from "@/lib/sil.actions";
import type { Card } from "@/lib/sil.card";
import { findingForAssistant, handoffName } from "@/lib/sil.handoff";
import { copySummary, findingToMarkdown, reportName } from "@/lib/sil.report";
import type { Finding, ReportEngine } from "@/lib/sil.schema";
import { ActionMenu, type Act } from "./ActionMenu";
import { shareActs } from "./TakeCard";

const file = (text: string, name: string) => void deliverFile(new Blob([text], { type: "text/markdown;charset=utf-8" }), name);

type Choice = Act & { hint: string; run: () => void };
/** Every way to take a whole result along, named after what it is good for. */
export function exportChoices(finding: Finding, id: string, engine?: ReportEngine | null, imported = false): Choice[] {
  return [
    { title: "Send it to a colleague", icon: Send, hint: "A readable report (.md) for a mail, a ticket, GitHub or Notion.", run: () => file(findingToMarkdown(finding, engine), `${reportName(finding, id)}.md`) },
    { title: "Continue with your AI assistant", icon: MessagesSquare, hint: "A file (.md) for ChatGPT, Claude or another assistant. It explains the report and first asks what you need.", run: () => file(findingForAssistant(finding, engine), handoffName(finding, id)) },
    { title: "Keep the evidence", icon: FileCheck2, hint: "All data of this one result with checksums (.json), to check or prove something later. You can open it here again.", run: () => void exportAudit(finding, id, engine) },
    { title: "Copy a short summary", icon: Copy, hint: "A few lines with the sources, for a chat.", run: () => void copyText(copySummary(finding, imported), "Summary copied") },
  ];
}

/** Share of a whole result: the report forms first, then the picture of its first lines. */
export function ExportMenu({ finding, id, engine, imported = false, card }: { finding: Finding; engine?: ReportEngine | null | undefined; id: string; imported?: boolean; card?: (() => Card) | undefined }) {
  const picture = card ? shareActs(card, null).filter((a) => a.icon === Image) : [];
  return <ActionMenu label="Share" name="this result" acts={[...exportChoices(finding, id, engine, imported), ...picture, { title: "Copy link", icon: Link2, hint: "Works in this browser only.", run: () => void copyText(`${window.location.origin}/result/${id}`, "Link copied. It only works in this browser.") }]} />;
}
