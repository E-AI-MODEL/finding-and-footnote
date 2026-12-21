import { createFileRoute } from "@tanstack/react-router";

import { newestKev } from "@/lib/sil.themes";

// Search suggestions only: the newest entries of one fixed public file, the CISA list of exploited
// vulnerabilities. It takes nothing from the caller, and what it returns is never a finding or evidence.
const FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

export const Route = createFileRoute("/api/trending")({
  server: {
    handlers: {
      GET: async () => {
        try {
          const upstream = await fetch(FEED, {
            redirect: "manual",
            headers: { Accept: "application/json", "User-Agent": "SIL-Explorer/1 (public research, read-only)" },
            signal: AbortSignal.timeout(20_000),
          });
          const newest = upstream.status === 200 ? newestKev(await upstream.json(), 8) : null;
          if (!newest) return new Response("Source not reachable", { status: 502, headers: { "Cache-Control": "no-store" } });
          return Response.json(newest, { headers: { "Cache-Control": "public, max-age=1800" } });
        } catch {
          return new Response("Source not reachable", { status: 502, headers: { "Cache-Control": "no-store" } });
        }
      },
    },
  },
});
