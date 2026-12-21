import { useEffect, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";

export const TOPBAR_CONTEXT = "topbar-context";
export const TOPBAR_ACTIONS = "topbar-actions";

/** Puts a page's own context or actions into the one top bar. Renders after the page has loaded in the browser. */
export function TopBarSlot({ slot, children }: { slot: typeof TOPBAR_CONTEXT | typeof TOPBAR_ACTIONS; children: ReactNode }) {
  const [target, setTarget] = useState<HTMLElement | null>(null);
  useEffect(() => {
    setTarget(document.getElementById(slot));
  }, [slot]);
  return target ? createPortal(children, target) : null;
}
