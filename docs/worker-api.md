# Worker API

The first runnable workflow checks a Maya and Arnold package manifest and saves an account-owned render draft. The Worker targets the Deadline Cloud Maya 2027 CPU pilot. Preflight compares declared package paths, checks the scene extension and pilot settings, and reports missing paths. It relies on the manifest supplied by the caller. The Maya integration will need to inspect actual files and verify the exact MtoA build against the provider.

## Try it locally

Start the Worker and apply the D1 migrations using the [development setup](../README.md#development). Better Auth provides email and password signup, sign-in, session lookup, and sign-out at `/api/auth/*`. The app uses Better Auth’s HttpOnly session cookie for requests.

```sh
origin=http://localhost:3001
cookies=$(mktemp)

curl -fsS -c "$cookies" "$origin/api/auth/sign-up/email" \
  -H "Origin: $origin" \
  -H 'Content-Type: application/json' \
  --data '{"name":"Pilot Artist","email":"pilot@example.com","password":"local-pilot-password"}' >/dev/null

manifest='{
  "name": "Loser / Shot 010",
  "frameStart": 101,
  "frameEnd": 103,
  "manifest": {
    "scenePath": "scenes/shot010.ma",
    "mayaVersion": "2027",
    "mtoaVersion": "5.6.1",
    "renderDevice": "cpu",
    "requiredAssets": ["textures/ground.tx"],
    "packagedFiles": ["scenes/shot010.ma", "textures/ground.tx"]
  }
}'

curl -fsS -b "$cookies" "$origin/api/renders/preflight" \
  -H "Origin: $origin" -H 'Content-Type: application/json' --data "$manifest"

curl -fsS -b "$cookies" "$origin/api/renders" \
  -H "Origin: $origin" -H 'Content-Type: application/json' --data "$manifest"

curl -fsS -b "$cookies" "$origin/api/renders"
rm "$cookies"
```

Use a new email for signup when repeating the example.

| Endpoint                      | Behavior                                                                                                                                                            |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `POST /api/renders/preflight` | Returns `valid` and an array of actionable `issues` without creating a draft.                                                                                       |
| `POST /api/renders`           | Saves a structurally valid request as a draft even when preflight has issues. Returns `201` with a `Location` header and the draft, manifest, and preflight result. |
| `GET /api/renders`            | Lists up to 50 draft summaries for the signed-in user, newest first. Pass the returned `nextCursor` as `?cursor=...` for the next page.                             |
| `GET /api/renders/:id`        | Returns the signed-in user’s draft and preflight result, or `404` if it is unavailable to that user.                                                                |

Send the manifest as JSON up to 256 KiB. Frame ranges are inclusive. Package paths use case-sensitive relative paths with forward slashes.

For retries, send an `Idempotency-Key` on `POST /api/renders`. Generate a fresh key for each new draft. The header accepts 1–128 letters, digits, periods, underscores, or hyphens. Repeating the same draft request with the same key returns the original draft and `Location`, even if the requests overlap. A changed request under the same key returns `409`. Each account has its own keys.

## Storage and deployment

The D1 migrations create the Better Auth tables and store each render’s owner, name, frame range, immutable manifest, and creation time. The owner index supports render history, and a unique key per account makes retries safe. The pilot has an individual account boundary. Shared studio access can be modeled when that workflow is introduced.

The Wrangler database ID is a local placeholder. A hosted environment needs a provisioned D1 database with that binding, the same migrations applied remotely, an HTTPS `BETTER_AUTH_URL`, and a separate `BETTER_AUTH_SECRET` configured as a Worker secret. Email verification and password recovery still need an email sender before public signup.

AWS submission, storage, and reconciliation are future integrations. For the AWS pilot, the customer’s regional S3 bucket holds scene packages and frames. Add a Queue when provider submission and status reconciliation need retries, and use R2 if the product needs Bisel-hosted previews or short-lived deliverables. [Provider research](provider-research.md#hosted-control-plane-and-product-pricing) describes those boundaries.
