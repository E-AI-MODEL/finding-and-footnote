import { Link } from "@tanstack/react-router";
import { ArrowLeft } from "lucide-react";
import type { ReactNode } from "react";

export const step = "press inline-flex min-h-12 flex-1 cursor-pointer items-center justify-center gap-2 rounded-lg action px-4 text-[15px] font-semibold disabled:cursor-not-allowed disabled:opacity-60 sm:flex-none sm:px-6";
export type Layer = { item?: string | undefined; view?: string | undefined };

/** The same two places on every deeper screen: back on the left, the one next step on the right. On a phone it stands at the bottom edge. */
export function ActionBar({ back, label, children }: { back: Layer; label: string; children?: ReactNode }) {
  return (
    <nav aria-label="Where to go" className="sil-action-bar">
      <Link to="." search={{ item: back.item, view: back.view }} className="inline-flex min-h-12 shrink-0 items-center gap-2 pr-3 text-[15px] font-medium"><ArrowLeft className="size-4 text-(--dossier-red)" aria-hidden="true" />{label}</Link>
      {children}
    </nav>
  );
}
