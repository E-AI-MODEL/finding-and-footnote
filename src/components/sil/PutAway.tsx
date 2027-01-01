import { toast } from "sonner";

import type { Card } from "@/lib/sil.card";
import { bringBack, keyOf, putAway } from "@/lib/sil.feed";

/** This card goes, and the next one takes its place. It comes back by itself when something about it changes. */
export function putCardAway(from: HTMLElement | null, card: Card, id?: string) {
  const key = keyOf(card, id);
  // Somebody on a keyboard or a screen reader goes on with the next card, not back to the top of the page.
  const li = from?.closest("li");
  const next = li?.nextElementSibling ?? li?.previousElementSibling;
  // After the menu has closed: closing it gives the focus back to its button.
  if (next instanceof HTMLElement) window.setTimeout(() => next.focus({ preventScroll: true }), 50);
  void putAway(card, id);
  toast("Put away. It comes back if something changes.", { action: { label: "Undo", onClick: () => void bringBack(key) } });
}

export const BringBack = ({ id, name }: { id: string; name: string }) => <button type="button" onClick={() => void bringBack(id)} className="inline-flex min-h-11 cursor-pointer items-center text-sm font-medium underline underline-offset-4">Bring back<span className="sr-only">: {name}</span></button>;
