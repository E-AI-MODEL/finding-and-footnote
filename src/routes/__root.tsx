import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  Outlet,
  Link,
  createRootRouteWithContext,
  useRouter,
  HeadContent,
  Scripts,
  type ErrorComponentProps,
} from "@tanstack/react-router";
import { useEffect, type ReactNode } from "react";

import { MainNav } from "@/components/sil/MainNav";
import { RunStrip } from "@/components/sil/RunStrip";
import { TOPBAR_ACTIONS, TOPBAR_CONTEXT } from "@/components/sil/TopBar";
import { Toaster } from "@/components/ui/sonner";
import appCss from "../styles.css?url";
import { reportLovableError } from "../lib/lovable-error-reporting";

function NotFoundComponent() {
  return (
    <div className="flex min-h-screen items-center justify-center bg-background px-4">
      <div className="max-w-md text-center">
        <h1 className="text-7xl font-bold text-foreground">404</h1>
        <h2 className="mt-4 text-xl font-semibold text-foreground">Page not found</h2>
        <p className="mt-2 text-sm text-muted-foreground">
          This page does not exist or has moved.
        </p>
        <div className="mt-6">
          <Link
            to="/"
            className="inline-flex h-11 items-center justify-center rounded-lg bg-primary px-5 text-sm font-medium text-primary-foreground transition-colors hover:bg-primary/90"
          >
            Go to the start page
          </Link>
        </div>
      </div>
    </div>
  );
}

function ErrorComponent({ error, reset }: ErrorComponentProps) {
  console.error(error);
  const router = useRouter();
  useEffect(() => {
    reportLovableError(error, { boundary: "tanstack_root_error_component" });
  }, [error]);

  return (
    <div className="flex min-h-screen items-center justify-center bg-background px-4">
      <div className="max-w-md text-center">
        <h1 className="text-xl font-medium tracking-tight text-foreground">
          This page did not load
        </h1>
        <p className="mt-2 text-sm text-muted-foreground">
          Something went wrong. Try again or go back to the start page.
        </p>
        <div className="mt-6 flex flex-wrap justify-center gap-2">
          <button
            onClick={() => {
              router.invalidate();
              reset();
            }}
            className="inline-flex h-11 items-center justify-center rounded-lg bg-primary px-5 text-sm font-medium text-primary-foreground transition-colors hover:bg-primary/90"
          >
            Try again
          </button>
          <a
            href="/"
            className="inline-flex h-11 items-center justify-center rounded-lg border border-input bg-card px-5 text-sm font-medium text-foreground transition-colors hover:bg-accent"
          >
            Go to the start page
          </a>
        </div>
      </div>
    </div>
  );
}

export const Route = createRootRouteWithContext<{ queryClient: QueryClient }>()({
  head: () => ({
    // Replace these placeholders with the app's name and description when first building the app.
    // Each content route, / included, must still set its own head(). Never add og:image or
    // twitter:image here: every page without its own would inherit the root's preview image.
    meta: [
      { charSet: "utf-8" },
      { name: "viewport", content: "width=device-width, initial-scale=1" },
      { title: "SIL Explorer" },
      { name: "description", content: "Find changes, discrepancies and stale data across public vulnerability sources." },
      { name: "robots", content: "noindex, nofollow" },
      { property: "og:title", content: "SIL Explorer" },
      { property: "og:description", content: "Find changes, discrepancies and stale data across public vulnerability sources." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
    links: [
      {
        rel: "stylesheet",
        href: appCss,
      },
      { rel: "preconnect", href: "https://fonts.googleapis.com" },
      { rel: "preconnect", href: "https://fonts.gstatic.com", crossOrigin: "anonymous" },
      {
        rel: "stylesheet",
        href: "https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500&family=IBM+Plex+Sans:wght@400;500;600&display=swap",
      },
      { rel: "icon", href: "/favicon.ico", type: "image/x-icon" },
    ],
  }),
  shellComponent: RootShell,
  component: RootComponent,
  notFoundComponent: NotFoundComponent,
  errorComponent: ErrorComponent,
});

function RootShell({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <head>
        <HeadContent />
      </head>
      <body>
        {children}
        <Scripts />
      </body>
    </html>
  );
}

function RootComponent() {
  const { queryClient } = Route.useRouteContext();

  return (
    <QueryClientProvider client={queryClient}>
      {/* Required: nested routes render here. Removing <Outlet /> breaks all child routes. */}
      <a
        href="#content"
        className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-50 focus:bg-background focus:px-3 focus:py-2"
      >
        Skip to content
      </a>
      <header className="group sticky top-0 z-40 border-b bg-card">
        <div className="mx-auto grid h-[51px] max-w-[58.5rem] grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-2 px-4 sm:gap-3 sm:px-5">
          <div className="flex items-center gap-2">
            <Link to="/" className="text-[17px] font-semibold tracking-tight whitespace-nowrap max-sm:group-has-[#topbar-context:not(:empty)]:hidden">
              SIL Explorer
            </Link>
          </div>
          <div id={TOPBAR_CONTEXT} className="flex min-w-0 items-center gap-2" />
          <div className="flex items-center gap-1.5">
            <Link to="/how-it-works" className="inline-flex min-h-11 items-center text-sm text-muted-foreground hover:text-foreground group-has-[#topbar-actions:not(:empty)]:hidden aria-[current=page]:font-medium aria-[current=page]:text-foreground">How it works</Link>
            <div id={TOPBAR_ACTIONS} className="flex items-center gap-1.5" />
          </div>
        </div>
        <MainNav />
        <RunStrip />
      </header>
      <main id="content" className="mx-auto min-h-[calc(100dvh-120px)] max-w-[58.5rem] px-4 pb-12 sm:px-5">
        <Outlet />
      </main>
      <footer className="border-t bg-card">
        <div className="mx-auto flex min-h-16 max-w-[58.5rem] flex-wrap items-center justify-between gap-3 px-4 py-4 text-xs text-muted-foreground sm:px-5">
          <span>SIL Explorer</span>
          <a href="https://www.eaimodel.nl" className="inline-flex items-baseline gap-1 rounded-md font-medium hover:text-brand">
            By <span className="font-mono text-sm font-medium tracking-tight text-brand">EAI</span>
          </a>
        </div>
      </footer>
      <Toaster position="top-center" />
    </QueryClientProvider>
  );
}
