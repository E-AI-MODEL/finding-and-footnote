import * as Menu from "@radix-ui/react-dialog";
import { Link, useRouterState } from "@tanstack/react-router";
import { ArrowUpRight, X } from "lucide-react";

import { useState, useEffect } from "react";
import { FUNCTIONS, FEED, SAVED, REMEMBER } from "@/lib/sil.places";
import { DOSSIER } from "@/data/dossier";

/** What stands behind the app. The functions and what belongs to the visitor are in the bar. */
export function MainNav() {
  const [dark, setDark] = useState(false);
  useEffect(() => {
    try {
      setDark(localStorage.getItem("sil:appearance") === "dark");
    } catch {
      /* Session only */
    }
  }, []);
  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
  }, [dark]);
  const path = useRouterState({ select: (state) => state.location.pathname });
  return (
    <Menu.Root key={path}>
      <Menu.Trigger type="button" className="sil-menu-button" aria-label="Open menu">
        <span className="sil-menu-lines" aria-hidden="true">
          <i />
          <i />
          <i />
        </span>
      </Menu.Trigger>
      <Menu.Portal>
        <Menu.Overlay className="sil-menu-overlay" />
        <Menu.Content className="sil-menu-drawer" aria-describedby={undefined}>
          <div className="sil-menu-head">
            <Menu.Title className="text-xl font-semibold">
              <Menu.Close asChild>
                <Link to="/">
                  Project SIL<span className="sr-only">, home</span>
                </Link>
              </Menu.Close>
            </Menu.Title>
            <Menu.Close type="button" className="sil-menu-button" aria-label="Close menu">
              <X size={20} strokeWidth={1.5} aria-hidden="true" />
            </Menu.Close>
          </div>
          <nav aria-label="Research">
            {FUNCTIONS.map((f) => (
              <Menu.Close key={f.to} asChild>
                <Link className="sil-menu-link font-semibold" to={f.to}>
                  {f.label}
                </Link>
              </Menu.Close>
            ))}
          </nav>
          <nav aria-label="Workspace" className="sil-menu-group">
            <p className="sil-section-tag">Workspace</p>
            {[FEED, SAVED, REMEMBER].map((f) => (
              <Menu.Close key={f.to} asChild>
                <Link className="sil-menu-link" to={f.to}>
                  {f.label}
                </Link>
              </Menu.Close>
            ))}
            <Menu.Close asChild>
              <Link className="sil-menu-link" to="/inquiry" search={{ view: "questions" }}>
                Open questions
              </Link>
            </Menu.Close>
            <button
              type="button"
              className="sil-menu-link w-full text-left"
              aria-pressed={dark}
              onClick={() => {
                setDark(!dark);
                try {
                  localStorage.setItem("sil:appearance", dark ? "light" : "dark");
                } catch {
                  /* Session only */
                }
              }}
            >
              Dark mode · {dark ? "On" : "Off"}
            </button>
          </nav>
          <nav aria-label="Background" className="sil-menu-group">
            <p className="sil-section-tag">Background</p>
            {(
              [
                ["/how-it-works", "How it works", "The method, the sources and the limits"],
                ["/archive", "Research cases", "Real cases of security information that got lost"],
              ] as const
            ).map(([to, label, detail]) => (
              <Menu.Close key={to} asChild>
                <Link
                  to={to}
                  aria-current={path === to ? "page" : undefined}
                  className="sil-menu-link"
                >
                  <span className="font-semibold">{label}</span>
                  <span className="text-sm text-muted-foreground">{detail}</span>
                </Link>
              </Menu.Close>
            ))}
            <a
              href={DOSSIER.pdf}
              target="_blank"
              rel="noopener noreferrer"
              className="sil-menu-link"
            >
              <span className="flex items-center gap-2 font-semibold">
                Research dossier (PDF) <ArrowUpRight size={14} aria-hidden="true" />
              </span>
              <span className="text-sm text-muted-foreground">Opens in a new window</span>
            </a>
          </nav>
        </Menu.Content>
      </Menu.Portal>
    </Menu.Root>
  );
}
