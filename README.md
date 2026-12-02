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

Use Node.js 24 and pnpm 10.34.5.

```sh
pnpm install --frozen-lockfile
pnpm dev
```

Open [the web shell](http://localhost:3001/) or request [the health route](http://localhost:3001/api/health). The health route checks that the web process can serve requests.

```sh
pnpm lint
pnpm format:check
pnpm typecheck
pnpm build
```

The pnpm workspace starts with `apps/web`. TanStack Start serves the shell and HTTP routes from the same app. Consider Hono if an external API later needs its own runtime or release cycle. TypeScript 7 checks types, Vite builds the app, Tailwind CSS 4 handles styles, and Oxlint and Oxfmt handle lint and formatting.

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
