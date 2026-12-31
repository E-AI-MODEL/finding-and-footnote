import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { readGithub } from "@/lib/github-read";

const GATEWAY = "https://connector-gateway.lovable.dev/github";
const asked: string[] = [];
let isPrivate = true;

/** Stands in for GitHub: a connection that can also see private repositories, as the owner's can. */
function github(url: string): Response {
  asked.push(url.slice(GATEWAY.length));
  const repo = /^\/repos\/[^/]+\/[^/?]+$/.test(url.slice(GATEWAY.length));
  return new Response(JSON.stringify(repo ? { private: isPrivate, visibility: isPrivate ? "private" : "public" } : [{ title: "secret plan" }]), { status: 200, headers: { "x-github-request-id": "1", "content-type": "application/json" } });
}
const get = (path: string) => readGithub(new Request(`https://app.example/api/github?u=${encodeURIComponent(path)}`));

describe("reading GitHub with the owner's connection", () => {
  beforeEach(() => {
    asked.length = 0;
    vi.useFakeTimers();
    vi.stubEnv("LOVABLE_API_KEY", "test");
    vi.stubEnv("GITHUB_API_KEY", "test");
    vi.stubGlobal("fetch", vi.fn((url: string) => Promise.resolve(github(url))));
  });
  afterEach(() => { vi.useRealTimers(); vi.unstubAllEnvs(); vi.unstubAllGlobals(); });

  it("gives nothing of a private repository, and does not even ask for it", async () => {
    isPrivate = true;
    for (const path of ["/repos/owner/hidden/pulls", "/repos/owner/hidden/commits?path=AGENTS.md", "/repos/owner/hidden/pulls/1/commits", "/repos/owner/hidden/issues/1", "/repos/owner/hidden/issues/1/comments?per_page=30"]) {
      const answer = await get(path);
      expect(answer.status, path).toBe(404);
      expect(await answer.text(), path).toBe("");
    }
    expect(new Set(asked)).toEqual(new Set(["/repos/owner/hidden"]));
  });

  it("refuses internal or ambiguous visibility, even for a fixed publisher", async () => {
    for (const body of [{ private: false }, { private: false, visibility: "internal" }, { visibility: "public" }]) {
      const fetcher = vi.fn(() => Promise.resolve(Response.json(body)));
      vi.stubGlobal("fetch", fetcher);
      expect((await get("/repos/cisagov/kev-data/commits")).status).toBe(404);
      expect(fetcher).toHaveBeenCalledTimes(1);
    }
  });

  it("checks visibility again on the very next read", async () => {
    isPrivate = false;
    expect((await get("/repos/owner/open/pulls")).status).toBe(200);
    isPrivate = true;
    expect((await get("/repos/owner/open/pulls")).status).toBe(404);
    expect(asked).toEqual(["/repos/owner/open", "/repos/owner/open/pulls", "/repos/owner/open"]);
  });
});
