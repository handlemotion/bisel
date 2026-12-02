declare namespace Cloudflare {
  interface Env {
    DB: D1Database;
    BETTER_AUTH_URL?: string;
    BETTER_AUTH_SECRET?: string;
  }
}
