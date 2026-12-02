import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";

const origin = "http://localhost:3001";
const password = "local-worker-smoke-2026";
const render = {
  name: "Loser / Arnold Preview",
  frameStart: 101,
  frameEnd: 103,
  manifest: {
    scenePath: "scenes/shot010.ma",
    mayaVersion: "2027",
    mtoaVersion: "5.6.1",
    renderDevice: "cpu",
    requiredAssets: ["textures/ground.tx"],
    packagedFiles: ["scenes/shot010.ma", "textures/ground.tx"],
  },
};

async function request(path, status, { cookie, json, headers = {}, ...init } = {}) {
  const response = await fetch(origin + path, {
    ...init,
    headers: {
      ...(cookie && { Cookie: cookie }),
      ...(json !== undefined && { Origin: origin, "Content-Type": "application/json" }),
      ...headers,
    },
    body: json === undefined ? init.body : JSON.stringify(json),
    redirect: "manual",
  });
  assert.equal(response.status, status, `${path}: ${await response.clone().text()}`);
  return response;
}

function sessionCookie(response) {
  const cookie = response.headers
    .getSetCookie()
    .find((value) => value.startsWith("better-auth.session_token="));
  assert.ok(cookie, "Better Auth issued a session cookie");
  assert.match(cookie, /HttpOnly/i);
  return cookie.split(";")[0];
}

async function signUp(name) {
  const email = `${randomUUID()}@example.com`;
  const response = await request("/api/auth/sign-up/email", 200, {
    method: "POST",
    json: { name, email, password },
  });
  return { email, cookie: sessionCookie(response) };
}

test("Worker readiness and protected render routes", async () => {
  const health = await request("/api/health", 200);
  assert.deepEqual(await health.json(), { status: "ok" });
  const ready = await request("/api/ready", 200);
  assert.deepEqual(await ready.json(), { status: "ready" });
  await request("/api/renders", 401);
  await request("/api/renders", 401, { method: "POST", json: render });
});

test("Better Auth sessions, render preflight, and owner-scoped D1 drafts", async () => {
  const { email, cookie } = await signUp("Render Owner");
  const session = await request("/api/auth/get-session", 200, { cookie });
  assert.equal((await session.json()).user.email, email);

  const invalid = await request("/api/renders", 422, {
    method: "POST",
    cookie,
    json: { ...render, frameEnd: 100 },
  });
  assert.deepEqual((await invalid.json()).issues[0].path, ["frameEnd"]);
  await request("/api/renders", 422, {
    method: "POST",
    cookie,
    json: { ...render, manifest: { ...render.manifest, scenePath: "../shot010.ma" } },
  });
  await request("/api/renders", 403, {
    method: "POST",
    cookie,
    json: render,
    headers: { Origin: "https://example.com" },
  });
  await request("/api/renders", 413, {
    method: "POST",
    cookie,
    json: { ...render, name: "a".repeat(256 * 1024) },
  });

  const incomplete = await request("/api/renders/preflight", 200, {
    method: "POST",
    cookie,
    json: {
      ...render,
      manifest: {
        ...render.manifest,
        renderDevice: "gpu",
        packagedFiles: [render.manifest.scenePath],
      },
    },
  });
  const failedPreflight = await incomplete.json();
  assert.equal(failedPreflight.valid, false);
  assert.deepEqual(
    failedPreflight.issues.map(({ field }) => field),
    ["renderDevice", "requiredAssets"],
  );
  assert.equal(failedPreflight.issues[1].path, "textures/ground.tx");
  const emptyList = await request("/api/renders", 200, { cookie });
  assert.deepEqual(await emptyList.json(), { renders: [], nextCursor: null });

  const created = await request("/api/renders", 201, { method: "POST", cookie, json: render });
  const draft = await created.json();
  assert.equal(draft.status, "draft");
  assert.deepEqual(draft.preflight, { valid: true, issues: [] });
  const location = created.headers.get("Location");
  assert.equal(location, `/api/renders/${draft.id}`);

  const detail = await request(location, 200, { cookie });
  assert.equal(detail.headers.get("Cache-Control"), "private, no-store");
  assert.deepEqual(await detail.json(), draft);
  const list = await request("/api/renders", 200, { cookie });
  assert.deepEqual(
    (await list.json()).renders.map(({ id }) => id),
    [draft.id],
  );

  const next = await request(`/api/renders?cursor=${draft.id}`, 200, { cookie });
  assert.deepEqual(await next.json(), { renders: [], nextCursor: null });

  const other = await signUp("Another Artist");
  await request(location, 404, { cookie: other.cookie });
  await request(`/api/renders?cursor=${draft.id}`, 400, { cookie: other.cookie });
  const otherList = await request("/api/renders", 200, { cookie: other.cookie });
  assert.deepEqual((await otherList.json()).renders, []);

  await request("/api/auth/sign-out", 200, { method: "POST", cookie, headers: { Origin: origin } });
  await request(location, 401, { cookie });
  const signedIn = await request("/api/auth/sign-in/email", 200, {
    method: "POST",
    json: { email, password },
  });
  await request(location, 200, { cookie: sessionCookie(signedIn) });
});
