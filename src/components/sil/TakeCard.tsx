import { Bookmark, ChevronDown, Copy, FileText, Hash, Image, Link2, type LucideIcon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { copyText, deliverFile } from "@/lib/sil.actions";
import { cardMarkdown, cardText, fileName, type Card } from "@/lib/sil.card";
import { keep, keyOf, letGo, useFeed } from "@/lib/sil.feed";

const button = "inline-flex min-h-11 cursor-pointer items-center gap-1.5 text-sm font-medium disabled:cursor-default disabled:opacity-60";
const OWN = "It holds values from your log, so read it before you share it.";

const said = (c: Card, done: string) => (c.own ? `${done}. ${OWN}` : done);

async function savePicture(c: Card) {
  try {
    const { cardImage } = await import("@/lib/sil.card-image");
    await deliverFile(await cardImage(c), fileName(c, "png"));
  } catch {
    toast.error("The picture could not be drawn. Copy the text instead.");
  }
}

function Item({ icon: Icon, title, hint, run }: { icon: LucideIcon; title: string; hint: string; run: () => void }) {
  return (
    <DropdownMenuItem className="h-auto min-h-11 items-start gap-3 rounded-xl px-3 py-2" onSelect={run}>
      <Icon className="mt-0.5 size-4 shrink-0 text-brand" aria-hidden="true" />
      <span>{title}<span className="block text-xs text-muted-foreground">{hint}</span></span>
    </DropdownMenuItem>
  );
}

/** Takes one card along, the same way in every function. The card is made on the tap, from the result and never from the page. */
export function TakeCard({ card, id, name, className = "" }: { card: () => Card; id?: string; name: string; className?: string }) {
  const [busy, setBusy] = useState(false);
  async function save(run: (c: Card) => Promise<void>) {
    const c = card();
    setBusy(true);
    if (c.own) toast(OWN);
    await run(c).catch(() => toast.error("The card could not be saved."));
    setBusy(false);
  }
  const shown = card();
  const { check } = shown;
  const key = keyOf(shown, id);
  const kept = useFeed().some((item) => item.key === key && item.kept);
  function toggle() {
    if (kept) { void letGo(key); toast("No longer kept"); return; }
    void keep(card(), id);
    toast.success(shown.own ? "Kept in your feed. It holds values from your log, and stays on this device." : "Kept in your feed, on this device");
  }
  return (
    <div className={`flex items-center gap-5 ${className}`}>
      <button type="button" onClick={() => { const c = card(); void copyText(cardText(c), said(c, "Copied as text")); }} className={button}><Copy className="size-4 shrink-0 text-brand" aria-hidden="true" /><span>Copy<span className="sr-only"> as text: {name}</span></span></button>
      <button type="button" aria-pressed={kept} onClick={toggle} className={button}><Bookmark className={`size-4 shrink-0 text-brand ${kept ? "fill-current" : ""}`} aria-hidden="true" /><span>{kept ? "Kept" : "Keep"}<span className="sr-only"> in your feed: {name}</span></span></button>
      <DropdownMenu>
        <DropdownMenuTrigger disabled={busy} className={button}>Share<span className="sr-only"> or save as a file: {name}</span><ChevronDown className="size-4 shrink-0 text-(--dossier-red)" aria-hidden="true" /></DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-72 max-w-[calc(100vw-2rem)] rounded-2xl p-1.5">
          <Item icon={Image} title="Picture (.png)" hint="The card as you see it, for a chat or a slide." run={() => void save(savePicture)} />
          <Item icon={FileText} title="Markdown (.md)" hint="A file for a ticket, GitHub or Notion." run={() => void save((c) => deliverFile(new Blob([cardMarkdown(c)], { type: "text/markdown;charset=utf-8" }), fileName(c, "md")))} />
          <DropdownMenuSeparator />
          <Item icon={Hash} title="Copy as Markdown" hint="Paste it straight into a ticket or a note." run={() => { const c = card(); void copyText(cardMarkdown(c), said(c, "Copied as Markdown")); }} />
          {check && <Item icon={Link2} title="Copy the link" hint="Opens the app, where anybody can check it." run={() => void copyText(check, "Link copied")} />}
        </DropdownMenuContent>
      </DropdownMenu>
    </div>
  );
}
