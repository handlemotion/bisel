# Bisel

Bisel is an open-source, hosted service for 3D rendering. An artist submits a scene revision, checks a few representative frames, and follows the full render through to downloadable outputs. Bisel handles the handoff to a render provider so the artist can work at the level of shots and frames.

This repository contains the initial product brief and a development scaffold. Bisel is intended to be operated as a hosted service. The local workspace is for development.

## Initial product brief

The first audience is independent artists and small studios that render sequences and revise them often. The working analogy is Vercel for 3D rendering: each submitted revision has a record of what ran, what it cost, and what it produced.

The first workflow to explore is a shot from _Loser_ in Maya and Arnold:

1. Submit a scene revision with its render settings and dependencies. Surface actionable preflight issues such as missing textures, references, or plugins.
2. Render a few representative frames. Review the output and use measured runtimes to estimate the full sequence cost and the uncertainty around it.
3. Submit the full sequence and follow frame progress, failures, retries, and spend.
4. Retrieve the EXRs and AOVs with enough context to trace them back to the revision and render settings.

A first prototype is useful when an artist can get from a real scene to reviewable frames, understand a failed frame, and see an estimate beside the eventual cost. Incremental uploads and a handoff to tools such as After Effects are follow-on questions. The first shot is a way to test the workflow. Supported software, submission surface, preview size, provider, pricing model, and retention can evolve as we learn.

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
