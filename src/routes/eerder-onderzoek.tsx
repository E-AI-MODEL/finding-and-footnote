import { createFileRoute, redirect } from "@tanstack/react-router";
import { z } from "zod";

import { linkText } from "@/lib/sil.search";

// The earlier address of the dossier archive. A case code in the old link still opens that case.
export const Route = createFileRoute("/eerder-onderzoek")({
  validateSearch: z.object({ geval: linkText }),
  beforeLoad: ({ search }) => {
    throw redirect({ to: "/archive", search: search.geval ? { case: search.geval } : {}, statusCode: 301 });
  },
});
