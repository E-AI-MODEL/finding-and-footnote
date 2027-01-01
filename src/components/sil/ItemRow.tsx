import { Link } from "@tanstack/react-router";
import { ChevronRight } from "lucide-react";
import type { ReactNode } from "react";

import type { Layer } from "./ActionBar";

/** One line of an overview. The whole line opens it; there is nothing else to tap in it. */
export function ItemRow({ tag, title, text, aside, to }: { tag: string; title: string; text?: string | null; aside?: ReactNode; to: Layer }) {
  return (
    <li>
      <Link to="." search={{ item: to.item, view: to.view }} className="sil-item-row">
        <span className="min-w-0">
          <span className="sil-section-tag block">{tag}{aside && <span className="text-brand"> · {aside}</span>}</span>
          <span className="mt-1 block text-[15px] leading-snug font-semibold break-words line-clamp-3">{title}</span>
          {text && text !== title && <span className="mt-0.5 block text-sm leading-snug break-words text-muted-foreground line-clamp-2">{text}</span>}
        </span>
        <ChevronRight className="size-5 shrink-0 text-(--dossier-red)" aria-hidden="true" />
      </Link>
    </li>
  );
}
