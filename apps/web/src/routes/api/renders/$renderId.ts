import { createFileRoute } from "@tanstack/react-router";

import { getRenderRequest } from "../../../server/renders/http";

export const Route = createFileRoute("/api/renders/$renderId")({
  server: {
    handlers: {
      GET: ({ context, params }) => getRenderRequest(params.renderId, context.renders),
    },
  },
});
