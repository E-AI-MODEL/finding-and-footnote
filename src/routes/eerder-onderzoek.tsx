import { createFileRoute, redirect } from "@tanstack/react-router";
import { z } from "zod";

// The earlier address of the dossier archive. A case code in the old link still opens that case.
export const Route = createFileRoute("/eerder-onderzoek")({
  validateSearch: z.object({ geval: z.string().optional() }),
  beforeLoad: ({ search }) => {
    throw redirect({ to: "/archive", search: search.geval ? { case: search.geval } : {}, statusCode: 301 });
  },
});
