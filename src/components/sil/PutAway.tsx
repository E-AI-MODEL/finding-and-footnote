import { X } from "lucide-react";
import type { MouseEvent } from "react";
import { toast } from "sonner";

import type { Card } from "@/lib/sil.card";
import { bringBack, keyOf, putAway } from "@/lib/sil.feed";

/** The cross in the corner of a card: this one goes, and the next one takes its place. It comes back by itself when something about it changes. */
export function PutAway({ card, id, name }: { card: () => Card; id?: string; name: string }) {
  function away(event: MouseEvent<HTMLButtonElement>) {
    const key = keyOf(card(), id);
    // Somebody on a keyboard or a screen reader goes on with the next card, not back to the top of the page.
    const li = event.currentTarget.closest("li");
    const next = li?.nextElementSibling ?? li?.previousElementSibling;
    if (next instanceof HTMLElement) next.focus({ preventScroll: true });
    void putAway(card(), id);
    toast("Put away. It comes back if something changes.", { action: { label: "Undo", onClick: () => void bringBack(key) } });
  }
  return <button type="button" onClick={away} className="-my-3 -mr-3 inline-flex size-11 shrink-0 cursor-pointer items-center justify-center" aria-label={`Put away: ${name}`}><X className="size-5 text-brand" aria-hidden="true" /></button>;
}

export const BringBack = ({ id, name }: { id: string; name: string }) => <button type="button" onClick={() => void bringBack(id)} className="inline-flex min-h-11 cursor-pointer items-center text-sm font-medium underline underline-offset-4">Bring back<span className="sr-only">: {name}</span></button>;
