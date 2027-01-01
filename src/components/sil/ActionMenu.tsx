import { ChevronDown, type LucideIcon } from "lucide-react";
import { useRef } from "react";

import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";

export type Act = { title: string; hint?: string | undefined; icon?: LucideIcon; run: (trigger: HTMLElement | null) => void };

/** The two menus of every screen: Share takes something along, More looks after it. Everything else on a screen leads on. */
export function ActionMenu({ label, name, acts, disabled = false }: { label: "Share" | "More"; name: string; acts: Act[]; disabled?: boolean }) {
  const trigger = useRef<HTMLButtonElement>(null);
  if (acts.length === 0) return null;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger ref={trigger} disabled={disabled} className="inline-flex min-h-11 cursor-pointer items-center gap-1.5 text-sm font-medium disabled:cursor-default disabled:opacity-60">
        {label}<span className="sr-only">: {name}</span><ChevronDown className="size-4 shrink-0 text-(--dossier-red)" aria-hidden="true" />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-80 max-w-[calc(100vw-2rem)] rounded-2xl p-1.5">
        {acts.map(({ title, hint, icon: Icon, run }) => (
          <DropdownMenuItem key={title} className="h-auto min-h-11 items-start gap-3 rounded-xl px-3 py-2" onSelect={() => run(trigger.current)}>
            {Icon && <Icon className="mt-0.5 size-4 shrink-0 text-brand" aria-hidden="true" />}
            <span>{title}{hint && <span className="block text-xs text-muted-foreground">{hint}</span>}</span>
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
