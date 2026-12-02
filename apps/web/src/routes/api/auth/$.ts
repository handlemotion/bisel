import { createFileRoute } from "@tanstack/react-router";

import { handleAuthRequest } from "../../../server/auth";

export const Route = createFileRoute("/api/auth/$")({
  server: {
    handlers: {
      GET: handleAuthRequest,
      POST: handleAuthRequest,
    },
  },
});
