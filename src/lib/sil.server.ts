import type { z } from "zod";
import type { BackendProblem, Reply } from "./sil.schema";

// The research service is a separate Python deployment. Its address and access key live in
// server-side secrets and never reach the browser.
async function connection(): Promise<{ url: string; token: string } | null> {
  const url = process.env["SIL_BACKEND_URL"];
  const token = process.env["SIL_BACKEND_TOKEN"];
  if (url && token) {
    // Anything that is not a web address (a key pasted into the wrong field, for instance) counts as not set up.
    const address = url.trim().replace(/\/+$/, "");
    return /^https:\/\/[^\s/]+$/.test(address) ? { url: address, token: token.trim() } : null;
  }
  if (import.meta.env.DEV) {
    // Local development only: a research service started on this machine with its default data folder.
    try {
      const fs = await import("node:fs/promises");
      const os = await import("node:os");
      const key = await fs.readFile(`${os.homedir()}/.sil-explorer/data/owner-token.txt`, "utf8");
      return { url: "http://127.0.0.1:8787", token: key.trim() };
    } catch {
      return null;
    }
  }
  return null;
}

function fail(problem: BackendProblem): { ok: false; problem: BackendProblem } {
  return { ok: false, problem };
}

export async function callBackend<S extends z.ZodType>(
  path: string,
  schema: S,
  init?: { method: "POST"; body?: unknown },
): Promise<Reply<z.infer<S>>> {
  const conn = await connection();
  if (!conn) return fail("not_configured");
  let response: Response;
  try {
    response = await fetch(conn.url + path, {
      method: init?.method ?? "GET",
      headers: {
        Authorization: `Bearer ${conn.token}`,
        ...(init?.body === undefined ? {} : { "Content-Type": "application/json" }),
      },
      ...(init?.body === undefined ? {} : { body: JSON.stringify(init.body) }),
      // A host that puts the service to sleep when idle needs up to a minute to answer the first request.
      signal: AbortSignal.timeout(60_000),
    });
  } catch {
    return fail("backend_unavailable");
  }
  if (response.status === 404) return fail("not_found");
  if (response.status === 400 || response.status === 413) return fail("rejected");
  if (response.status === 503) {
    const body: unknown = await response.json().catch(() => null);
    const busy =
      typeof body === "object" && body !== null && "code" in body && body.code === "busy";
    return fail(busy ? "busy" : "backend_unavailable");
  }
  if (!response.ok) {
    console.error(`SIL backend ${path} answered ${response.status}`);
    return fail("backend_unavailable");
  }
  const parsed = schema.safeParse(await response.json().catch(() => null));
  if (!parsed.success) {
    console.error(`SIL backend ${path} answered outside the contract`, parsed.error.issues.slice(0, 3));
    return fail("invalid_response");
  }
  return { ok: true, data: parsed.data };
}
