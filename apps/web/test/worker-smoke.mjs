import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { test } from "node:test";
import { createTestHarness } from "wrangler";

const origin = "http://localhost";
async function startWorker(t, { authOrigin = origin, migrate = true } = {}) {
  const worker = createTestHarness({
    workers: [
      {
        configPath: new URL("../dist/server/wrangler.json", import.meta.url),
        vars: { BETTER_AUTH_URL: authOrigin },
        secrets: { BETTER_AUTH_SECRET: randomBytes(32).toString("hex") },
      },
    ],
  });
  t.after(() => worker.close());
  await worker.listen();
  if (migrate) await worker.getWorker().applyD1Migrations("DB");

  const send = (path, status, init) => request(worker, path, status, init);
  return { worker, request: send, signUp: (name) => signUp(send, name) };
}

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

async function request(worker, path, status, { cookie, json, headers = {}, ...init } = {}) {
  const response = await worker.fetch(origin + path, {
    ...init,
    signal: AbortSignal.timeout(10_000),
    headers: {
      ...(cookie && { Cookie: cookie }),
      ...(json !== undefined && { Origin: origin, "Content-Type": "application/json" }),
      ...headers,
    },
    body: json === undefined ? init.body : JSON.stringify(json),
    redirect: "manual",
  });
  assert.equal(response.status, status, `${init.method ?? "GET"} ${path}`);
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

async function signUp(request, name) {
  const email = `${randomUUID()}@example.com`;
  const response = await request("/api/auth/sign-up/email", 200, {
    method: "POST",
    json: { name, email, password },
  });
  assert.equal(response.headers.get("Cache-Control"), "private, no-store");
  return { email, cookie: sessionCookie(response) };
}

test("Worker readiness and protected render routes", async (t) => {
  const { worker, request } = await startWorker(t, { migrate: false });
  const health = await request("/api/health", 200);
  assert.deepEqual(await health.json(), { status: "ok" });
  await request("/api/ready", 503);
  await worker.getWorker().applyD1Migrations("DB");
  const ready = await request("/api/ready", 200);
  assert.deepEqual(await ready.json(), { status: "ready" });
  await request("/api/renders", 401);
  await request("/api/renders", 401, { method: "POST", json: render });
  await request("/api/renders/preflight", 401, { method: "POST", json: render });

  const { DB } = await worker.getWorker().getEnv();
  await DB.prepare("DROP INDEX render_owner_request_key_idx").run();
  await request("/api/ready", 503);
});

test("readiness rejects an invalid auth origin independently of D1", async (t) => {
  const { request } = await startWorker(t, { authOrigin: "http://bisel.example" });
  await request("/api/health", 200);
  const ready = await request("/api/ready", 503);
  assert.deepEqual(await ready.json(), { status: "unavailable" });
});

test("Better Auth sessions, render preflight, and owner-scoped D1 drafts", async (t) => {
  const { request, signUp } = await startWorker(t);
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

test("concurrent draft retries reuse the same row and keep idempotency keys owner-scoped", async (t) => {
  const { request, signUp } = await startWorker(t);
  const headers = { "Idempotency-Key": randomUUID() };
  const { cookie } = await signUp("Retrying Artist");
  const submission = { method: "POST", cookie, json: render, headers };
  await request("/api/renders", 400, {
    ...submission,
    headers: { "Idempotency-Key": "key with spaces" },
  });

  const [first, retry] = await Promise.all([
    request("/api/renders", 201, submission),
    request("/api/renders", 201, submission),
  ]);
  const location = first.headers.get("Location");
  assert.equal(retry.headers.get("Location"), location);
  assert.deepEqual(await retry.json(), await first.json());
  await request("/api/renders", 409, {
    ...submission,
    json: { ...render, frameEnd: render.frameEnd + 1 },
  });

  const list = await request("/api/renders", 200, { cookie });
  const { renders } = await list.json();
  assert.equal(renders.length, 1);
  assert.equal(renders[0].frameEnd, render.frameEnd);

  const other = await signUp("Independent Artist");
  const otherDraft = await request("/api/renders", 201, { ...submission, cookie: other.cookie });
  assert.notEqual(otherDraft.headers.get("Location"), location);
  await request(location, 404, { cookie: other.cookie });
});

test("render pagination returns each draft once across the page boundary", async (t) => {
  const { request, signUp } = await startWorker(t);
  const { cookie } = await signUp("Artist With Render History");
  const ids = new Set();
  for (let index = 0; index < 51; index++) {
    const response = await request("/api/renders", 201, { method: "POST", cookie, json: render });
    ids.add((await response.json()).id);
  }

  const first = await request("/api/renders", 200, { cookie });
  const page = await first.json();
  assert.equal(page.renders.length, 50);
  assert.equal(page.nextCursor, page.renders.at(-1).id);
  const next = await request(`/api/renders?cursor=${page.nextCursor}`, 200, { cookie });
  const last = await next.json();
  assert.equal(last.renders.length, 1);
  assert.equal(last.nextCursor, null);
  const received = [...page.renders, ...last.renders].map(({ id }) => id);
  assert.deepEqual(new Set(received), ids);
});
