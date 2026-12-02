import { betterAuth } from "better-auth";
import { env } from "cloudflare:workers";

let auth: ReturnType<typeof createAuth> | undefined;

function createAuth() {
  const { BETTER_AUTH_URL: configuredOrigin, BETTER_AUTH_SECRET: secret } = env;
  const url = URL.parse(configuredOrigin ?? "");
  const localHttp =
    url?.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);

  if (!url || (url.protocol !== "https:" && !localHttp) || url.href !== `${url.origin}/`) {
    throw new Error("Set BETTER_AUTH_URL to an HTTPS origin or a loopback HTTP origin.");
  }
  if (!secret || secret.trim().length < 32) {
    throw new Error("Set BETTER_AUTH_SECRET to a secret of at least 32 characters.");
  }

  return betterAuth({
    appName: "Bisel",
    baseURL: url.origin,
    secret,
    database: env.DB,
    emailAndPassword: { enabled: true },
    rateLimit: { enabled: true, storage: "database" },
    advanced: { ipAddress: { ipAddressHeaders: ["cf-connecting-ip"] } },
  });
}

function getAuth() {
  return (auth ??= createAuth());
}

export async function getSignedInUserId(headers: Headers) {
  const session = await getAuth().api.getSession({ headers, query: { disableRefresh: true } });
  return session?.user.id;
}

export function getAuthOrigin() {
  return getAuth().options.baseURL;
}

export async function checkAuthReadiness() {
  const instance = getAuth();
  try {
    await instance.api.ok();
  } catch (error) {
    // Wrangler migrations do not invalidate Better Auth's cached schema verdict.
    if (auth === instance) auth = undefined;
    throw error;
  }
}

export async function handleAuthRequest({ request }: { request: Request }) {
  const result = await getAuth().handler(request);
  const response = new Response(result.body, result);
  response.headers.set("Cache-Control", "private, no-store");
  return response;
}
