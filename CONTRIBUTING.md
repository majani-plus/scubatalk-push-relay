# Contributing to the ScubaTalk push relay

Thanks for helping. ScubaTalk is a community project, not affiliated with ScubaBoard. Also read [AGENTS.md](AGENTS.md): its privacy and cost rules apply to everyone, not only coding agents.

## Setup

```sh
git clone https://github.com/majani-plus/scubatalk-push-relay
cd scubatalk-push-relay
bun install
bun run test        # offline
bun run typecheck
```

## Before you open a pull request

- `bun run test` and `bun run typecheck` pass, and new behaviour has a test in `test/`.
- The relay never logs or stores readable notification content, and secrets stay in `wrangler secret put`, never in files.
- Every request path stays cheap to reject (rate limit, size cap, signature check) before KV or the Durable Object is touched.
- Protocol changes (`/register`, `/wp`, `/blob`, payload keys `wp` and `blob`) need a matching change in [scubatalk-app](https://github.com/majani-plus/scubatalk-app). Say in the PR how you kept them in sync.
- Deploys are done by the maintainers.

## License

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
