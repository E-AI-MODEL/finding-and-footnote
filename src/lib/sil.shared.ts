// The news for somebody who has not checked anything yet: one check of Nuggets that the project runs every six hours (.github/workflows/news.yml),
// kept as one file. Nothing about the visitor is sent, and nothing that is older than twelve hours is shown.
import { useQuery } from "@tanstack/react-query";
import { z } from "zod";

import type { News } from "./sil.news";
import { findingSchema } from "./sil.schema";

const FILE = "https://raw.githubusercontent.com/E-AI-MODEL/finding-and-footnote/latest-news/news.json";
export const MAX_AGE = 12 * 3_600_000;
const AHEAD = 10 * 60_000;      // a clock that runs a little behind is no reason to hide the news

const sharedSchema = z.object({ schema: z.literal("sil-explorer/shared-news/v1"), observed_at: z.string().max(40), card: z.string().max(20), fixes: findingSchema.shape.fixes.unwrap() });
export type Shared = { at: string; news: News[] };

export function isFresh(at: string | null | undefined, now: number): boolean {
  const age = now - Date.parse(at ?? "");
  return age <= MAX_AGE && age >= -AHEAD;
}

/** The items with the one whose turn it is first, or null when the file is not what it should be. */
export function readShared(raw: unknown): Shared | null {
  const file = sharedSchema.safeParse(raw);
  if (!file.success) return null;
  const { card, fixes, observed_at } = file.data;
  return { at: observed_at, news: [...fixes.filter((n) => n.id === card), ...fixes.filter((n) => n.id !== card)] };
}

export function useShared() {
  return useQuery({
    queryKey: ["shared-news"], staleTime: 10 * 60_000, refetchInterval: 30 * 60_000, retry: 1,
    queryFn: async () => {
      const reply = await fetch(FILE, { credentials: "omit", referrerPolicy: "no-referrer", signal: AbortSignal.timeout(10_000) });
      return reply.ok ? readShared(await reply.json()) : null;
    },
  });
}
