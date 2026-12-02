import { createMiddleware } from "@tanstack/react-start";
import { env } from "cloudflare:workers";
import { z } from "zod";

import { getAuthOrigin, getSignedInUserId } from "../auth";
import { preflightManifest, renderInput, type RenderInput } from "./manifest";
import { renderStore, type RenderStore } from "./store";

const renderId = z.uuid();
const maxManifestBodyBytes = 256 * 1024;
const requestKeyPattern = /^[A-Za-z0-9._-]{1,128}$/;
const readMethods = new Set(["GET", "HEAD", "OPTIONS"]);

function json(data: unknown, init?: ResponseInit) {
  const headers = new Headers(init?.headers);
  headers.set("Cache-Control", "private, no-store");
  return Response.json(data, { ...init, headers });
}

function error(status: number, message: string) {
  return json({ message }, { status });
}

export const requireRenderOwner = createMiddleware().server(async ({ request, next }) => {
  const ownerId = await getSignedInUserId(request.headers);
  if (!ownerId) return error(401, "Sign in to access renders.");

  const origin = request.headers.get("Origin");
  if (!readMethods.has(request.method) && origin !== null && origin !== getAuthOrigin()) {
    return error(403, "Use the Bisel origin for render requests.");
  }

  return next({ context: { renders: renderStore(env.DB, ownerId) } });
});

async function readRenderInput(request: Request) {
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
        await reader.cancel().catch(() => undefined);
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

function withPreflight<T extends { manifest: RenderInput["manifest"] }>(draft: T) {
  return { ...draft, preflight: preflightManifest(draft.manifest) };
}

export async function preflightRenderRequest(request: Request) {
  const input = await readRenderInput(request);
  if (input instanceof Response) return input;
  return json(preflightManifest(input.manifest));
}

export async function createRenderRequest(request: Request, renders: RenderStore) {
  const requestKey = request.headers.get("Idempotency-Key");
  if (requestKey !== null && !requestKeyPattern.test(requestKey)) {
    return error(
      400,
      "Use 1–128 letters, digits, periods, underscores, or hyphens for Idempotency-Key.",
    );
  }
  const input = await readRenderInput(request);
  if (input instanceof Response) return input;

  const draft = await renders.create(input, requestKey);
  if (!draft)
    return error(409, "This Idempotency-Key was already used for a different render request.");
  return json(withPreflight(draft), {
    status: 201,
    headers: { Location: `/api/renders/${draft.id}` },
  });
}

export async function listRenderRequests(request: Request, renders: RenderStore) {
  const cursor = new URL(request.url).searchParams.get("cursor");
  if (cursor !== null && !renderId.safeParse(cursor).success) {
    return error(400, "Use a cursor from your render list.");
  }
  const page = await renders.list(cursor);
  if (!page) return error(400, "Use a cursor from your render list.");
  return json(page);
}

export async function getRenderRequest(id: string, renders: RenderStore) {
  const draft = await renders.get(id);
  if (!draft) return error(404, "Render not found.");
  return json(withPreflight(draft));
}
