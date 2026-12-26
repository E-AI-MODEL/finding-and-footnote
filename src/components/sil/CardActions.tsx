import { Copy, Download } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { copyText, deliverFile } from "@/lib/sil.actions";
import { cardName, cardText } from "@/lib/sil.card";
import type { News } from "@/lib/sil.news";

const button = "inline-flex min-h-11 cursor-pointer items-center gap-1.5 text-sm font-medium disabled:cursor-default disabled:opacity-60";

/** Takes one item along: the text for a chat, or the card as a picture. Neither says what the visitor uses. */
export function CardActions({ n, at }: { n: News; at: string }) {
  const [busy, setBusy] = useState(false);
  async function save() {
    setBusy(true);
    try {
      const { cardImage } = await import("@/lib/sil.card-image");
      await deliverFile(await cardImage(n, at), cardName(n));
    } catch {
      toast.error("The card could not be drawn. Copy the text instead.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="ml-auto flex items-center gap-5">
      <button type="button" onClick={() => void copyText(cardText(n, at), "Copied as text")} className={button}><Copy className="size-4 shrink-0 text-brand" aria-hidden="true" /><span>Copy<span className="sr-only"> {n.record} as text</span></span></button>
      <button type="button" disabled={busy} onClick={() => void save()} className={button}><Download className="size-4 shrink-0 text-brand" aria-hidden="true" /><span>Save card<span className="sr-only"> {n.record}</span></span></button>
    </div>
  );
}
