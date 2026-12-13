# ScubaTalk push relay

A Cloudflare Worker that lets ScubaBoard's Web Push reach the [ScubaTalk app](https://github.com/majani-plus/scubatalk-app). It never sees notification content: ScubaBoard encrypts every push for a key that exists only on the phone (RFC 8291), and the relay forwards the ciphertext unchanged.

> ScubaTalk is an unofficial app for the ScubaBoard forums. It isn't affiliated with or endorsed by ScubaBoard. Posts and usernames belong to ScubaBoard and its members.

```
ScubaBoard ──Web Push (encrypted, VAPID-signed)──▶ /wp/<id> ──▶ APNs / FCM ──▶ phone decrypts and shows it
```

**Status:** in production at `push.scubatalk.app` for the ScubaTalk app. The app works without a relay: push notifications stay off unless the app is built with `PUSH_ENABLED=1` and `EXPO_PUBLIC_PUSH_RELAY_URL` pointing at a deployed relay. Anyone building the app can deploy their own copy of this Worker, with their own APNs and Firebase credentials.

## How it fits together

| Repo                                                                  | What                                                                                                  |
| --------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| [`scubatalk-app`](https://github.com/majani-plus/scubatalk-app)       | The app: registers with the relay, subscribes the relay's endpoint on ScubaBoard, decrypts the pushes |
| [`scubatalk-client`](https://github.com/majani-plus/scubatalk-client) | The ScubaTalk SDK: the Web Push subscribe and unsubscribe calls on ScubaBoard                         |
| `scubatalk-push-relay` (this repo)                                    | The relay                                                                                             |
| [`scubatalk-web`](https://github.com/majani-plus/scubatalk-web)       | The website, scubatalk.app                                                                            |

## What it stores

One KV entry per device: platform, push token, and a hash of the device's manage key. No account, username, content or IP address.

## Endpoints

| Method | Path               | Who                  | What                                                                                                                                                                      |
| ------ | ------------------ | -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| POST   | `/register`        | app                  | `{platform: "ios" \| "android", token}` → `{id, manageKey, endpoint}`. The app subscribes `endpoint` on ScubaBoard.                                                       |
| PUT    | `/register/<id>`   | app (`x-manage-key`) | New push token.                                                                                                                                                           |
| DELETE | `/register/<id>`   | app (`x-manage-key`) | Forget the device. Works even when the ScubaBoard unsubscribe failed.                                                                                                     |
| GET    | `/blob/<id>/<key>` | app                  | One-time fetch of a push too large to inline. 404 for unknown devices or keys.                                                                                            |
| POST   | `/wp/<id>`         | ScubaBoard           | Web Push. Only accepted with a valid VAPID signature from ScubaBoard's key, addressed to this origin. Returns 410 for unknown devices so the site drops the subscription. |

Payloads over ~2.8 KB are not inlined (APNs and FCM cap at 4 KB), and ScubaBoard pads every push to about 3 KB, so most pushes take this path: the relay keeps the encrypted bytes in the device's `Mailbox` Durable Object and sends a `blob` URL. The app fetches it once (`GET /blob/<id>/<key>`, then deleted; anything unfetched is dropped after 15 minutes) and decrypts it on the phone. The relay never sees the text.

## Requirements

- [Bun](https://bun.sh) 1.4 or newer (installs and runs the scripts; tests run on Node's built-in test runner, Node 22.18 or newer)
- A Cloudflare account to deploy (the free plan is enough); Wrangler is a pinned dev dependency
- For real pushes: an Apple Push Notifications key and a Firebase project with a service account

## Develop

```sh
git clone https://github.com/majani-plus/scubatalk-push-relay
cd scubatalk-push-relay
bun install
bun run test        # node --test, offline
bun run typecheck
bun run dev         # local Worker (wrangler dev)
```

## Configuration

Plain variables in `wrangler.jsonc`: `APNS_TOPIC` (the app's bundle id, `app.scubatalk`) and `APNS_ENV` (`production` or `sandbox`). Bindings: the `DEVICES` KV namespace, the `MAILBOX` Durable Object and two rate limiters.

Secrets, set with `bunx wrangler secret put <NAME>` (never in files):

| Secret                                                  | What                                                                  |
| ------------------------------------------------------- | --------------------------------------------------------------------- |
| `SCUBABOARD_VAPID_KEY`                                  | ScubaBoard's public VAPID key (the site's `pushAppServerKey`)         |
| `APNS_KEY_P8`, `APNS_KEY_ID`, `APNS_TEAM_ID`            | Apple Push Notifications auth key, its id and the team id             |
| `FCM_PROJECT_ID`, `FCM_CLIENT_EMAIL`, `FCM_PRIVATE_KEY` | Firebase project id and a service account's email and private key     |
| `SENTRY_DSN` (optional)                                 | Error reports, see below. `SENTRY_RELEASE` is set by `bun run deploy` |

## Deploy

1. `bunx wrangler kv namespace create DEVICES` and put its id in `wrangler.jsonc` (the id there is the ScubaTalk deployment's). If you deploy your own copy, also change `routes` to your own domain, `APNS_TOPIC` to your app's bundle id, and the Sentry project in the `sourcemaps` script in `package.json`.
2. Set the secrets above.
3. Deploy: `bun run deploy`. It builds into `dist/` with source maps, deploys with `SENTRY_RELEASE` = the current git commit, then runs `bun run sourcemaps`, which creates that release in Sentry and uploads the source map so error stack traces point at `src/` lines. The upload needs the [Sentry CLI](https://cli.sentry.dev) logged in (`sentry auth login`) or `SENTRY_AUTH_TOKEN`; if it fails, the deploy still stands and you can rerun `bun run sourcemaps`. Commit before deploying so the release matches the code.
   - Without Sentry, `bunx wrangler deploy` alone works.

## Error reports (optional)

With `SENTRY_DSN` set, unexpected errors and failed APNs/FCM sends go to Sentry. Errors only: no traces, no request bodies, headers, cookies, query strings or user info, and device ids and mailbox keys in paths are replaced with `:id`. Without the secret, nothing is sent.

Cost: one Worker request per push. The free tier covers 100,000 a day.

## Safeguards

- Only ScubaBoard's VAPID key can push (signature, audience and expiry checked).
- Workers rate limiting (no storage cost): 10 registrations per IP per minute, 30 pushes per device per minute.
- Body size enforced on the bytes read (8 KB JSON, 4 KB Web Push).
- Manage keys are stored hashed; unknown devices get 410 so the site drops them.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). Report security problems privately: see [SECURITY.md](SECURITY.md) (email **hello@scubatalk.app**).

## Licence

MIT © 2026 Majani Plus LLC. See [LICENSE](LICENSE).
