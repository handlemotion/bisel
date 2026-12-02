import { betterAuth } from "better-auth";
import { env } from "cloudflare:workers";

export function createAuth() {
  const { BETTER_AUTH_URL: baseURL, BETTER_AUTH_SECRET: secret } = env;

  if (!baseURL || !secret || secret.length < 32) {
    throw new Error("Set BETTER_AUTH_URL and a BETTER_AUTH_SECRET of at least 32 characters.");
  }

  return betterAuth({
    appName: "Bisel",
    baseURL,
    secret,
    database: env.DB,
    emailAndPassword: { enabled: true },
    rateLimit: { enabled: true, storage: "database" },
    advanced: { ipAddress: { ipAddressHeaders: ["cf-connecting-ip"] } },
  });
}
