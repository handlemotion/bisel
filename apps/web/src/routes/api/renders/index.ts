import { createFileRoute } from "@tanstack/react-router";

import { createRenderRequest, listRenderRequests } from "../../../server/renders/http";

export const Route = createFileRoute("/api/renders/")({
  server: {
    handlers: {
      GET: ({ request, context }) => listRenderRequests(request, context.renders),
      POST: ({ request, context }) => createRenderRequest(request, context.renders),
    },
  },
});
