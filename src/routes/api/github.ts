import { createFileRoute } from "@tanstack/react-router";

import { readGithub } from "@/lib/github-read";

export const Route = createFileRoute("/api/github")({ server: { handlers: { GET: ({ request }) => readGithub(request) } } });
