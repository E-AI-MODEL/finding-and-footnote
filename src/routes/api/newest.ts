import { createFileRoute } from "@tanstack/react-router";

import { cveRecordUrl, cveTitle, newestCves, type Newest } from "@/lib/sil.themes";

// Search suggestions only: the identifiers in the last update of the CVE Program, from its own public list.
// It takes nothing from the caller, and what it returns is never a finding or evidence.
const LIST = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/delta.json";

async function read(url: string): Promise<unknown> {
  const reply = await fetch(url, { redirect: "manual", headers: { "User-Agent": "SIL-Explorer/1 (public research, read-only)" }, signal: AbortSignal.timeout(10_000) });
  if (reply.status !== 200) throw new Error(`Source answered ${reply.status}`);
  return reply.json();
}

export const Route = createFileRoute("/api/newest")({
  server: {
    handlers: {
      GET: async () => {
        try {
          const newest = newestCves(await read(LIST), 4);
          if (!newest) throw new Error("Unexpected list");
          // A record that cannot be read keeps its identifier and simply has no title.
          const items = await Promise.all(newest.ids.map(async (cve) => ({ cve, title: await read(cveRecordUrl(cve)).then(cveTitle, () => null) })));
          const body: Newest = { kind: newest.kind, at: newest.at, total: newest.total, items };
          return Response.json(body, { headers: { "Cache-Control": "public, max-age=600" } });
        } catch {
          return new Response("Source not reachable", { status: 502, headers: { "Cache-Control": "no-store" } });
        }
      },
    },
  },
});
