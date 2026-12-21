import { createServerFn } from "@tanstack/react-start";

import { deepSearchInputSchema } from "./deep-search";

/** Selects only from the browser's existing leads; the browser then runs the real research engine. */
export const selectDeepLead = createServerFn({ method: "POST" })
  .inputValidator((input: unknown) => deepSearchInputSchema.parse(input))
  .handler(async ({ data }) => {
    const { chooseDeeperCandidate } = await import("./deep-search.server");
    const choice = await chooseDeeperCandidate(data);
    return { query: choice.candidate.query };
  });
