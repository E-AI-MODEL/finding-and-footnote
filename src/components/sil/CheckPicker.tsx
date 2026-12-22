import * as Dialog from "@radix-ui/react-dialog";
import { Link } from "@tanstack/react-router";
import { ArrowRight, X } from "lucide-react";

import { CHECKS } from "@/components/sil/WhichOne";

export function CheckPicker() {
  return (
    <Dialog.Root>
      <Dialog.Trigger type="button" className="sil-primary-action">
        Run a check <ArrowRight size={15} aria-hidden="true" />
      </Dialog.Trigger>
      <Dialog.Portal>
        <Dialog.Overlay className="sil-menu-overlay" />
        <Dialog.Content className="sil-menu-drawer sil-check-picker">
          <div className="sil-menu-head">
            <Dialog.Title className="text-xl font-semibold">Run a check</Dialog.Title>
            <Dialog.Close type="button" className="sil-menu-button" aria-label="Close check picker">
              <X size={20} strokeWidth={1.5} aria-hidden="true" />
            </Dialog.Close>
          </div>
          <Dialog.Description className="sr-only">Choose a check or open a saved result.</Dialog.Description>
          <nav aria-label="SIL tools">
            {CHECKS.map(({ to, name, when }) => (
              <Dialog.Close key={to} asChild>
                <Link to={to} className="sil-menu-link sil-check-picker-link">
                  <span><strong>{name}</strong><span className="block text-sm text-muted-foreground">{when}</span></span>
                  <ArrowRight size={15} aria-hidden="true" />
                </Link>
              </Dialog.Close>
            ))}
            <Dialog.Close asChild>
              <Link to="/results" className="sil-menu-link sil-check-picker-link">
                <span><strong>Saved results</strong><span className="block text-sm text-muted-foreground">Reopen a check or import a report</span></span>
                <ArrowRight size={15} aria-hidden="true" />
              </Link>
            </Dialog.Close>
          </nav>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
