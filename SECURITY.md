# Security Policy

## Reporting a vulnerability

Please don't open a public issue. Use GitHub's **Report a vulnerability** button (Security > Advisories) on this repository, or email **hello@scubatalk.app**. You'll get a reply within a week.

Relevant reports include:

- Pushes accepted without a valid ScubaBoard VAPID signature, or delivered to the wrong device.
- Registrations that can be changed or deleted without the device's manage key.
- Anything that lets the relay, its logs or its error reports see readable notification content, push tokens beyond their KV entry, or secrets.
- Ways to run up the owner's Cloudflare bill that get past the rate limits and size caps.
- Dependency vulnerabilities that affect the Worker.

Problems in the app belong to [scubatalk-app](https://github.com/majani-plus/scubatalk-app/security) and the SDK to [scubatalk-client](https://github.com/majani-plus/scubatalk-client/security). If unsure, report here.
