import { createServerFn } from "@tanstack/react-start";

import { deepSearchInputSchema } from "./deep-search";

const requests: number[] = [];
const MAX_AI_SELECTIONS_PER_MINUTE = 8;

/** Selects only from the browser's existing leads; the browser then runs the real research engine. */
export const selectDeepLead = createServerFn({ method: "POST" })
  .inputValidator((input: unknown) => deepSearchInputSchema.parse(input))
  .handler(async ({ data }) => {
    const now = Date.now();
    while (requests[0] !== undefined && now - requests[0] >= 60_000) requests.shift();
    const first = data.candidates[0];
    if (!first) throw new Error("No candidate supplied");
    if (data.candidates.length === 1 || requests.length >= MAX_AI_SELECTIONS_PER_MINUTE) return { query: first.query };
    requests.push(now);
    const { chooseDeeperCandidate } = await import("./deep-search.server");
    const choice = await chooseDeeperCandidate(data);
    return { query: choice.candidate.query };
  });
