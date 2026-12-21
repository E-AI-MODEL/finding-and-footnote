import { createFileRoute, redirect } from "@tanstack/react-router";

// The earlier address of a result. Links that were shared before the switch to English keep working.
export const Route = createFileRoute("/onderzoek/$id")({
  beforeLoad: ({ params }) => {
    throw redirect({ to: "/result/$id", params: { id: params.id }, statusCode: 301 });
  },
});
