import { createFileRoute } from "@tanstack/react-router";

import { preflightRenderRequest } from "../../../server/render-api";

export const Route = createFileRoute("/api/renders/preflight")({
  server: {
    handlers: {
      POST: ({ request }) => preflightRenderRequest(request),
    },
  },
});
