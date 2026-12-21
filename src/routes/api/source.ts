import { createFileRoute } from "@tanstack/react-router";

// The research engine runs in the visitor's browser and reads the public sources directly. One source,
// www.cisa.gov, does not let browsers read it, so this route passes on exactly that one public file.
// It takes no address from the caller: only the fixed paths below.
const ALLOWED = new Set(["/sites/default/files/feeds/known_exploited_vulnerabilities.json"]);
const PASSED_ON = ["content-type", "last-modified", "etag", "date"];

export const Route = createFileRoute("/api/source")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const path = new URL(request.url).searchParams.get("path") ?? "";
        if (!ALLOWED.has(path)) return new Response("Not available", { status: 400 });
        let upstream: Response;
        try {
          upstream = await fetch(`https://www.cisa.gov${path}`, {
            redirect: "manual",
            headers: { Accept: "application/json", "User-Agent": "SIL-Explorer/1 (public research, read-only)" },
            signal: AbortSignal.timeout(20_000),
          });
        } catch {
          return new Response("Source not reachable", { status: 502 });
        }
        const headers = new Headers({ "Cache-Control": "no-store" });
        for (const name of PASSED_ON) {
          const value = upstream.headers.get(name);
          if (value) headers.set(name, value);
        }
        return new Response(upstream.status === 200 ? upstream.body : null, { status: upstream.status === 200 ? 200 : upstream.status >= 400 ? upstream.status : 502, headers });
      },
    },
  },
});
