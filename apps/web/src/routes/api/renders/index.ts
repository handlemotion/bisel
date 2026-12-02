import { createFileRoute } from "@tanstack/react-router";

import { createRenderRequest, listRenderRequests } from "../../../server/render-api";

export const Route = createFileRoute("/api/renders/")({
  server: {
    handlers: {
      GET: ({ request }) => listRenderRequests(request),
      POST: ({ request }) => createRenderRequest(request),
    },
  },
});
