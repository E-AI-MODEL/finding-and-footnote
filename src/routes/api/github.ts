import { createFileRoute } from "@tanstack/react-router";
import { planGithubRequest } from "@/lib/github-proxy";

// The research engine reads GitHub from the visitor's browser, where GitHub allows only a handful of
// requests per hour. This route makes the same read-only requests through the owner's GitHub connection,
// which has far more room. It never takes a free address: src/lib/github-proxy.ts allows only the fixed,
// public request shapes the engine uses, and it never returns anything from a private repository.
const GATEWAY = "https://connector-gateway.lovable.dev/github";
const PASSED_ON = ["content-type", "link", "x-ratelimit-remaining", "x-ratelimit-reset", "retry-after", "last-modified", "etag", "date"];
const ACCEPT = /^[a-z0-9.+/*;=, -]{1,200}$/i;
const knownPublic = new Map<string, boolean>();

const off = () => new Response("GitHub connection not available", { status: 503, headers: { "Cache-Control": "no-store" } });

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

async function ask(target: string, accept: string, lovableKey: string, githubKey: string) {
  return fetch(GATEWAY + target, {
    redirect: "manual",
    headers: { Accept: accept, Authorization: `Bearer ${lovableKey}`, "X-Connection-Api-Key": githubKey },
    signal: AbortSignal.timeout(20_000),
  });
}

export const Route = createFileRoute("/api/github")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const plan = planGithubRequest(new URL(request.url).searchParams.get("u") ?? "");
        if (!plan) return new Response("Not available", { status: 400 });
        const lovableKey = process.env["LOVABLE_API_KEY"];
        const githubKey = process.env["GITHUB_API_KEY"];
        if (!lovableKey || !githubKey) return off();
        const wanted = request.headers.get("accept") ?? "";
        const accept = ACCEPT.test(wanted) ? wanted : "application/vnd.github+json";
        try {
          if (plan.mustBePublic && knownPublic.get(plan.mustBePublic) !== true) {
            const repo = await ask(`/repos/${plan.mustBePublic}`, "application/vnd.github+json", lovableKey, githubKey);
            if (repo.status === 404) return new Response(null, { status: 404 });
            // One refused repository is not a broken connection: only report that when GitHub itself did not answer.
            if (repo.status !== 200) return repo.headers.get("x-github-request-id") ? new Response(null, { status: repo.status }) : off();
            const body: unknown = await repo.json();
            const isPublic = isRecord(body) && body["private"] === false;
            if (knownPublic.size > 500) knownPublic.clear();
            knownPublic.set(plan.mustBePublic, isPublic);
            if (!isPublic) return new Response(null, { status: 404 });
          }
          const upstream = await ask(plan.target, accept, lovableKey, githubKey);
          // A refusal that does not come from GitHub itself means the connection is not usable:
          // tell the engine so it reads GitHub directly instead.
          if (!upstream.headers.get("x-github-request-id") && upstream.status !== 200) {
            console.error(`GitHub connection failed [${upstream.status}]: ${(await upstream.text()).slice(0, 300)}`);
            return off();
          }
          const headers = new Headers({ "Cache-Control": "no-store" });
          for (const name of PASSED_ON) {
            const value = upstream.headers.get(name);
            if (value) headers.set(name, value);
          }
          return new Response(upstream.status === 200 ? upstream.body : null, { status: upstream.status, headers });
        } catch (error) {
          console.error("GitHub connection not reachable", error);
          return off();
        }
      },
    },
  },
});
