import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  Outlet,
  Link,
  useRouterState,
  createRootRouteWithContext,
  useRouter,
  HeadContent,
  Scripts,
  type ErrorComponentProps,
} from "@tanstack/react-router";
import { CHANGES } from "@/data/changes";
import { formatMoment } from "@/lib/sil.format";
import { useEffect, type ReactNode } from "react";

import { AutoNews } from "@/components/sil/AutoNews";
import { MainNav } from "@/components/sil/MainNav";
import { TabBar } from "@/components/sil/TabBar";
import { RunStrip } from "@/components/sil/RunStrip";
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
            className="inline-flex h-11 items-center justify-center rounded-lg action px-5 text-sm font-medium"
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
            className="inline-flex h-11 items-center justify-center rounded-lg action px-5 text-sm font-medium"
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
      { name: "description", content: "Read which products are being attacked and which fixes were not enough, in plain words." },
      { name: "robots", content: "noindex, nofollow" },
      { property: "og:title", content: "SIL Explorer" },
      { property: "og:description", content: "Read which products are being attacked and which fixes were not enough, in plain words." },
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
      { rel: "manifest", href: "/manifest.webmanifest" },
      { rel: "apple-touch-icon", href: "/apple-touch-icon.png" },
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
  const wide = useRouterState({ select: (state) => state.location.pathname === "/" });

  return (
    <QueryClientProvider client={queryClient}>
      {/* Required: nested routes render here. Removing <Outlet /> breaks all child routes. */}
      <a
        href="#content"
        className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-50 focus:bg-background focus:px-3 focus:py-2"
      >
        Skip to content
      </a>
      <header className="sil-topbar sticky top-0 z-40 border-b bg-background">
        <div className="sil-topbar-inner">
          <Link to="/" className="sil-wordmark">Project SIL</Link>
          <TabBar />
          <MainNav />
        </div>
        <RunStrip />
        <AutoNews />
      </header>
      <main id="content" data-wide={wide || undefined} className="sil-main mx-auto min-h-[calc(100dvh-128px)] max-w-[58.5rem] px-4 pb-12 sm:px-5">
        <Outlet />
      </main>
      <footer className="border-t bg-card">
        <div className="mx-auto flex min-h-16 max-w-[58.5rem] flex-wrap items-center justify-between gap-3 px-4 py-4 text-xs text-muted-foreground sm:px-5">
          <span>Project SIL. <a href="/how-it-works#changes" className="underline underline-offset-4">Last changed on {formatMoment(CHANGES[0]?.[0] ?? null)}</a></span>
          <a href="https://www.eaimodel.nl" className="inline-flex items-baseline gap-1 rounded-md font-medium hover:text-brand">
            By <span className="font-mono text-sm font-medium tracking-tight text-brand">EAI</span>
          </a>
        </div>
      </footer>
      <Toaster position="top-center" />
    </QueryClientProvider>
  );
}
