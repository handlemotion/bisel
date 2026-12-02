import { createFileRoute } from "@tanstack/react-router";
import { env } from "cloudflare:workers";

import { checkAuthReadiness } from "../../server/auth";
import { checkRenderReadiness } from "../../server/renders/store";

export const Route = createFileRoute("/api/ready")({
  server: {
    handlers: {
      GET: async () => {
        const headers = { "Cache-Control": "no-store" };
        try {
          await checkRenderReadiness(env.DB);
          await checkAuthReadiness();
          return Response.json({ status: "ready" }, { headers });
        } catch (error) {
          console.error("Worker readiness check failed", error);
          return Response.json({ status: "unavailable" }, { status: 503, headers });
        }
      },
    },
  },
});
