# AGENTS.md: ScubaTalk push relay

Cloudflare Worker that forwards ScubaBoard's encrypted Web Push to APNs/FCM for the ScubaTalk app. Read `README.md`.

- `bun install`, `bun run test` (must pass), `bun run typecheck` (must pass).
- Never log or store readable notification content, tokens beyond the KV entry, or secrets. The one exception is the `Mailbox` Durable Object: pushes too large to inline (ScubaBoard pads every push to ~3 KB) wait there as the site's ciphertext, which the relay can't decrypt, until the device fetches them once (`GET /blob/:id/:key`), or for 15 minutes at most. Error reports go to Sentry (`SENTRY_DSN` secret) with no traces, request bodies, headers, user info or device ids (paths are scrubbed to `:id`). Secrets go in `wrangler secret put`, never in files.
- Keep every request path cheap to reject (rate limit, size cap, signature check) before KV is touched: the owner pays for overage.
- The app side lives in `scubatalk-app` (`src/features/push`, `modules/web-push`, `plugins/with-push.js`); keep the protocol (`POST /register`, `PUT|DELETE /register/:id`, `POST /wp/:id`, payload keys `wp` and `blob`) in sync with it.

## Brand (standing rule)

Names and wording follow `scubatalk-app/design/brand/BRAND.md` (https://github.com/majani-plus/scubatalk-app/blob/main/design/brand/BRAND.md). In short: **ScubaTalk** (one word, never "Scuba Talk"), **ScubaTalk SDK** (package `scubatalk-client`), **ScubaBoard** (never "Scuba Board"), **Majani Plus** (legal pages: Majani Plus for Wholesale and Retail Trade LLC). Lowercase `scubatalk` only in identifiers. Always say the app is unofficial and not affiliated with ScubaBoard.
