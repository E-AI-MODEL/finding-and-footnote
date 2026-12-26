import type { ComponentProps, ReactNode } from "react";
import { ChevronDown } from "lucide-react";
import { cn } from "@/lib/utils";

export function DisclosureSummary({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <summary className={cn("sil-disclosure-summary", className)}>
      <span className="min-w-0 flex-1">{children}</span>
      <ChevronDown className="sil-disclosure-icon size-4 shrink-0" aria-hidden="true" />
    </summary>
  );
}

/** Every fold in the app has this one form: a line above it, the text on the edge of the card, a red arrow. A fold that stands by itself is a card (`panel`). */
export function Disclosure({ label, children, className, ...props }: Omit<ComponentProps<"details">, "children"> & { label: ReactNode; children: ReactNode }) {
  return (
    <details className={cn("sil-fold min-w-0", className)} {...props}>
      <DisclosureSummary>{label}</DisclosureSummary>
      {children}
    </details>
  );
}
