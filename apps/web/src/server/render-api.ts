import { env } from "cloudflare:workers";
import { z } from "zod";

import { createAuth } from "./auth";
import { preflightManifest, renderInput } from "./render-manifest";
import { createRender, getRender, listRenders } from "./renders";

const cursorId = z.uuid();
const maxManifestBodyBytes = 256 * 1024;

function json(data: unknown, init?: ResponseInit) {
  const headers = new Headers(init?.headers);
  headers.set("Cache-Control", "private, no-store");
  return Response.json(data, { ...init, headers });
}

function error(status: number, message: string) {
  return json({ message }, { status });
}

async function getOwner(request: Request) {
  const session = await createAuth().api.getSession({
    headers: request.headers,
    query: { disableRefresh: true },
  });
  return session?.user.id;
}

async function readRenderInput(request: Request) {
  const origin = request.headers.get("Origin");
  if (origin && origin !== new URL(env.BETTER_AUTH_URL).origin) {
    return error(403, "Use the Bisel origin for render requests.");
  }

  const mediaType = request.headers.get("Content-Type")?.split(";")[0]?.trim().toLowerCase();
  if (mediaType !== "application/json" || !request.body) {
    return error(415, "Send the render manifest as application/json.");
  }
  if (Number(request.headers.get("Content-Length")) > maxManifestBodyBytes) {
    return error(413, "The render request must be at most 256 KiB.");
  }

  const reader = request.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let bytes = 0;
  let text = "";
  let body: unknown;

  try {
    let chunk = await reader.read();
    while (!chunk.done) {
      bytes += chunk.value.byteLength;
      if (bytes > maxManifestBodyBytes) {
        await reader.cancel();
        return error(413, "The render request must be at most 256 KiB.");
      }
      text += decoder.decode(chunk.value, { stream: true });
      chunk = await reader.read();
    }
    body = JSON.parse(text + decoder.decode());
  } catch {
    return error(400, "The request body must be valid JSON.");
  } finally {
    reader.releaseLock();
  }

  const input = renderInput.safeParse(body);
  if (!input.success) {
    const issues = input.error.issues.map(({ path, message }) => ({ path, message }));
    return json({ message: "Check the render request.", issues }, { status: 422 });
  }
  return input.data;
}

export async function preflightRenderRequest(request: Request) {
  if (!(await getOwner(request))) return error(401, "Sign in to check a render.");
  const input = await readRenderInput(request);
  if (input instanceof Response) return input;
  return json(preflightManifest(input.manifest));
}

export async function createRenderRequest(request: Request) {
  const ownerId = await getOwner(request);
  if (!ownerId) return error(401, "Sign in to create a render.");
  const input = await readRenderInput(request);
  if (input instanceof Response) return input;

  const render = await createRender(env.DB, ownerId, input);
  return json(
    { ...render, status: "draft", preflight: preflightManifest(render.manifest) },
    { status: 201, headers: { Location: `/api/renders/${render.id}` } },
  );
}

export async function listRenderRequests(request: Request) {
  const ownerId = await getOwner(request);
  if (!ownerId) return error(401, "Sign in to list your renders.");

  const cursor = new URL(request.url).searchParams.get("cursor");
  if (cursor !== null && !cursorId.safeParse(cursor).success) {
    return error(400, "Use a cursor from your render list.");
  }
  const page = await listRenders(env.DB, ownerId, cursor);
  if (!page) return error(400, "Use a cursor from your render list.");
  return json({
    renders: page.renders.map((render) => ({ ...render, status: "draft" })),
    nextCursor: page.nextCursor,
  });
}

export async function getRenderRequest(request: Request, id: string) {
  const ownerId = await getOwner(request);
  if (!ownerId) return error(401, "Sign in to open a render.");
  const render = await getRender(env.DB, ownerId, id);
  if (!render) return error(404, "Render not found.");
  return json({ ...render, status: "draft", preflight: preflightManifest(render.manifest) });
}
