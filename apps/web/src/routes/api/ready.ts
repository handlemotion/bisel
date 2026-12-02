import { createFileRoute } from "@tanstack/react-router";
import { env } from "cloudflare:workers";

export const Route = createFileRoute("/api/ready")({
  server: {
    handlers: {
      GET: async () => {
        const headers = { "Cache-Control": "no-store" };
        try {
          await env.DB.prepare(
            'SELECT 1 FROM "user", "session", "account", "verification", "rateLimit", "render" WHERE 0',
          ).all();
          return Response.json({ status: "ready" }, { headers });
        } catch (error) {
          console.error("D1 readiness check failed", error);
          return Response.json({ status: "unavailable" }, { status: 503, headers });
        }
      },
    },
  },
});
