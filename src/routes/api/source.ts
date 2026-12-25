import { createFileRoute } from "@tanstack/react-router";
import { planSourceRequest, metadataLimit } from "@/lib/source-proxy";

// The research engine runs in the visitor's browser and reads the public sources directly. One source,
// www.cisa.gov, does not let browsers read it, so this route passes on exactly that one public file.
// It takes no address from the caller: only the fixed paths below.

const PASSED_ON = ["content-type", "last-modified", "etag", "date"];

export const Route = createFileRoute("/api/source")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const params = new URL(request.url).searchParams;
        const target = planSourceRequest(params.get("host") ?? "www.cisa.gov", params.get("path") ?? "", params.get("query") ?? "");
        if (!target) return new Response("Not available", { status: 400 });
        let upstream: Response;
        try {
          upstream = await fetch(target, {
            redirect: "manual",
            headers: { Accept: "application/json, text/plain", "User-Agent": "SIL-Explorer/1 (public research, read-only)" },
            signal: AbortSignal.timeout(new URL(target).hostname === "vulnerability.circl.lu" ? 8_000 : 20_000),
          });
        } catch {
          return new Response("Source not reachable", { status: 502 });
        }
        const headers = new Headers({ "Cache-Control": "no-store" });
        // Never stream an unlimited third-party body into Pyodide.
        if (upstream.status === 200) {
          const reader = upstream.body?.getReader();
          const chunks: Uint8Array[] = [];
          let size = 0;
          while (true) {
            if (!reader) break;
            const next = await reader.read();
            if (next.done) break;
            size += next.value.byteLength;
            if (size > metadataLimit(new URL(target).hostname, new URL(target).pathname)) { await reader.cancel(); return new Response("Source response exceeds the capture limit", { status: 413 }); }
            chunks.push(next.value);
          }
          for (const name of PASSED_ON) { const value = upstream.headers.get(name); if (value) headers.set(name, value); }
          return new Response(new Blob(chunks.map(c => Uint8Array.from(c))), { headers });
        }
        for (const name of PASSED_ON) {
          const value = upstream.headers.get(name);
          if (value) headers.set(name, value);
        }
        return new Response(upstream.status === 200 ? upstream.body : null, { status: upstream.status === 200 ? 200 : upstream.status >= 400 ? upstream.status : 502, headers });
      },
    },
  },
});
