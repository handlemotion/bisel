import { createFileRoute } from "@tanstack/react-router";

import { getRenderRequest } from "../../../server/render-api";

export const Route = createFileRoute("/api/renders/$renderId")({
  server: {
    handlers: {
      GET: ({ request, params }) => getRenderRequest(request, params.renderId),
    },
  },
});
