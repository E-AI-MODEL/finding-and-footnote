import { Bookmark, Copy, FileText, Hash, Image, Link2, X } from "lucide-react";
import { toast } from "sonner";

import { copyText, deliverFile } from "@/lib/sil.actions";
import { cardMarkdown, cardText, fileName, type Card } from "@/lib/sil.card";
import { keep, keyOf, letGo, useFeed } from "@/lib/sil.feed";
import { ActionMenu, type Act } from "./ActionMenu";
import { putCardAway } from "./PutAway";

const OWN = "It holds values from your log, so read it before you share it.";
const said = (c: Card, done: string) => (c.own ? `${done}. ${OWN}` : done);

async function save(c: Card, run: (c: Card) => Promise<void>) {
  if (c.own) toast(OWN);
  await run(c).catch(() => toast.error("The card could not be saved. Copy the text instead."));
}

/** Every way to take one card along. The card is made on the tap, from the result and never from the page. */
export function shareActs(card: () => Card, check: string | null): Act[] {
  return [
    { icon: Copy, title: "Copy as text", hint: "For a chat or a mail.", run: () => { const c = card(); void copyText(cardText(c), said(c, "Copied as text")); } },
    { icon: Image, title: "Picture (.png)", hint: "The card as you see it, for a chat or a slide.", run: () => void save(card(), async (c) => { const { cardImage } = await import("@/lib/sil.card-image"); await deliverFile(await cardImage(c), fileName(c, "png")); }) },
    { icon: FileText, title: "Markdown (.md)", hint: "A file for a ticket, GitHub or Notion.", run: () => void save(card(), (c) => deliverFile(new Blob([cardMarkdown(c)], { type: "text/markdown;charset=utf-8" }), fileName(c, "md"))) },
    { icon: Hash, title: "Copy as Markdown", hint: "Paste it straight into a ticket or a note.", run: () => { const c = card(); void copyText(cardMarkdown(c), said(c, "Copied as Markdown")); } },
    ...(check ? [{ icon: Link2, title: "Copy the link", hint: "Opens the app, where anybody can check it.", run: () => void copyText(check, "Link copied") }] : []),
  ];
}

/** Share and More of one card, the same in every function. `away` also offers to put it away, where a next card can take its place. */
export function TakeCard({ card, id, name, className = "", away = false }: { card: () => Card; id?: string; name: string; className?: string; away?: boolean }) {
  const shown = card();
  const key = keyOf(shown, id);
  const kept = useFeed().some((item) => item.key === key && item.kept);
  const more: Act[] = [
    { icon: Bookmark, title: kept ? "No longer keep" : "Keep", hint: kept ? "Takes it out of your kept cards." : "In your feed, on this device.", run: () => {
      if (kept) { void letGo(key); toast("No longer kept"); return; }
      void keep(card(), id);
      toast.success(shown.own ? "Kept in your feed. It holds values from your log, and stays on this device." : "Kept in your feed, on this device");
    } },
    ...(away ? [{ icon: X, title: "Put away", hint: "It comes back if something changes.", run: (trigger: HTMLElement | null) => putCardAway(trigger, card(), id) }] : []),
  ];
  return (
    <div className={`flex items-center gap-5 ${className}`}>
      {kept && <span className="inline-flex items-center gap-1 text-sm text-muted-foreground"><Bookmark className="size-3.5 fill-current" aria-hidden="true" />Kept</span>}
      <ActionMenu label="Share" name={name} acts={shareActs(card, shown.check)} />
      <ActionMenu label="More" name={name} acts={more} />
    </div>
  );
}
