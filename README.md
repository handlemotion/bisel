# Bisel

Bisel is an open-source, hosted cloud renderer for independent artists and small studios. Submit a scene, see how the render is going and what it costs, then download the frames. Bisel handles the handoff to the render provider.

## Initial product brief

Use one Maya and Arnold shot from _Loser_ to test the basic workflow:

1. Submit a scene with its assets and frame range. Show missing dependencies and incompatible settings clearly.
2. Run the render. Show frame progress, actionable errors, and a cost estimate or spend as the provider makes it available.
3. Download the finished frames. A small preview render can use the same flow with a shorter frame range.

The first useful release is one an artist can use to get finished frames without learning a render farm's infrastructure. Each render keeps its own settings, status, and outputs. If repeat submissions get hard to find, group renders under a named shot and show its previous versions. A shot is optional. Asset management, review and approval, and compositing integrations are outside the product brief.

AWS Deadline Cloud is the first integration to test. GridMarkets is the first partner to evaluate for a single Bisel invoice. The [provider and pricing research](docs/provider-research.md) covers public rates, commercial questions, and how to measure cost per delivered frame on the same scene.

## Development

Use Node.js 24 and pnpm 10.34.5. Local development uses a Cloudflare Worker and a persistent local D1 database. It requires no Cloudflare or AWS account.

```sh
pnpm install --frozen-lockfile
cp -n apps/web/.dev.vars.example apps/web/.dev.vars
# Set BETTER_AUTH_SECRET in apps/web/.dev.vars to a random secret
# of at least 32 characters. Generate one with openssl rand -hex 32.
pnpm db:migrate
pnpm dev
```

Open [the web shell](http://localhost:3001/) on the same origin configured in `.dev.vars`. [Health](http://localhost:3001/api/health) checks that the Worker can serve requests. [Readiness](http://localhost:3001/api/ready) also checks auth configuration and the D1 schema. If you change the dev port, update `BETTER_AUTH_URL` to match.

The HTTP smoke suite builds the Worker, starts it with Wrangler, and applies the migrations to disposable D1 databases. It can run without a dev server or local auth secrets.

```sh
pnpm test:smoke
pnpm lint
pnpm format:check
pnpm typecheck
pnpm build
```

The pnpm workspace starts with `apps/web`. TanStack Start serves the shell and HTTP routes from the same Worker. Better Auth uses the native D1 binding for accounts, sessions, and rate limits. D1 also stores owner-scoped render metadata, so the pilot needs no separate database service. The [Worker API guide](docs/worker-api.md) shows how to sign up, check a scene manifest, and save a draft.

### Scaffold generator

[Better-T-Stack](https://www.npmjs.com/package/create-better-t-stack) generated the starter workspace. This command reproduces the upstream starter in a fresh directory. Bisel trims demo components and unused dependencies, then sets TypeScript to 7.

```sh
pnpm dlx create-better-t-stack@3.49.3 create bisel \
  --frontend tanstack-start --backend self --runtime none --api none \
  --database none --orm none --auth none --payments none \
  --addons oxlint --examples none --package-manager pnpm \
  --db-setup none --web-deploy none --server-deploy none --open none \
  --no-git --no-install --disable-analytics --no-render-title
```

## License

[MIT](LICENSE)
