import { createFileRoute, redirect } from "@tanstack/react-router";

// The earlier address of the result list.
export const Route = createFileRoute("/onderzoeken")({
  beforeLoad: () => {
    throw redirect({ to: "/results", statusCode: 301 });
  },
});
