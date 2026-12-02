import { createFileRoute } from "@tanstack/react-router";

import { requireRenderOwner } from "../../../server/renders/http";

export const Route = createFileRoute("/api/renders")({
  server: { middleware: [requireRenderOwner] },
});
