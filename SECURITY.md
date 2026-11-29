# Security policy

Aegis is a security tool, so its own security matters more than usual. This page says how to report a
problem, what we promise in return, and what Aegis does not protect against (so nobody relies on it for
that).

## Reporting a vulnerability

- **Privately**, please: GitHub's [private vulnerability report](https://github.com/facei7505-droid/Aegis/security/advisories/new)
  or Telegram [@makakke4](https://t.me/makakke4). Not a public issue.
- Russian, Kazakh or English.
- A request, a payload or a short script that shows the problem is enough. Say which version
  (`aegis --version` or the commit) and which part: shield, Edge gateway, connector, watchdog, healer.

What happens next:

| | |
| --- | --- |
| Reply that we have it | within 48 hours |
| First assessment (real or not, how bad) | within 5 days |
| Fix for a bypass of the origin lock, the connector or the editor pass, or anything that lets one request hurt other sites | target 7 days, with a regression test |
| Fix for a shield miss (a payload that gets through) | next release; the payload joins the test suite |
| Credit | in the changelog and REVIEW.md, under the name you choose (or none) |

Aegis is maintained by one person (with an AI pair programmer, see the README). These are targets,
not a contract; you will be told if one slips and why.

## Safe harbour

Testing in good faith is welcome: on your own installation, the demo shop (`aegis/demo_app/vulnshop`,
vulnerable on purpose) or the labs in `benchmarks/`. Please do not test against sites other people
protect with Aegis, do not degrade service for them, and do not keep data you see. We will not take
legal steps against research that follows this page.

## In scope

- Shield bypasses that lead to a real effect on a protected app (SQL, commands, files, XSS that runs).
- Origin lock: reaching a site's server around Aegis, forging `X-Aegis-Auth`, the editor pass or a
  failover token; replaying a signed request somewhere it was not meant for.
- The Edge gateway: request smuggling or desync, one client exhausting the server for everyone,
  cache poisoning (the static cache must only ever hold a file every visitor gets the same), Telegram
  commands acting on another client's site.
- The healer: a patch that changes behaviour it should not, AI output that escapes its guardrails.

## Out of scope

- The demo shop and the vulnerable apps in the lab being vulnerable.
- A payload in a public list that the shield misses but that does nothing against the app behind it.
  Those are detection gaps: open an issue, or measure them in `REAL_WORLD.md`.
- Volumetric DDoS against a server without a network in front of it (see below).

## What Aegis does not protect against

Read this before you rely on it.

- **Volumetric DDoS.** One server with one uplink is filled by a large flood before any software sees
  a request. Put Cloudflare (free plan) in front: `aegis edge cloudflare on`, then let only Cloudflare
  reach the server. Aegis handles what reaches it: application-level floods (rate limits, per-client
  concurrency, siege mode with proof-of-work), and visitors are still told apart behind Cloudflare.
- **A determined attacker against signatures alone.** The shield is signatures, libinjection and
  OWASP CRS lists, plus an optional learned profile. On the same requests it is close to OWASP CRS at
  its default level (see `REAL_WORLD.md`, "Aegis next to OWASP CRS"); like CRS it misses things.
- **Attacks that look like normal use**: stolen passwords, business-logic abuse, a bug in what the
  site's own admin is allowed to do.
- **The site's server itself**: outdated PHP, a leaked FTP password, a plugin that writes files
  outside the web path. Site guard notices some of the results (new outside scripts, defacement); it
  does not prevent them.

## How the project checks itself

- Every change runs the full test suite on Linux, macOS and Windows (GitHub Actions), including
  property tests and the regression test of every finding in `REVIEW.md`.
- `REVIEW.md` lists each review round: what a separate reviewer found and how it was fixed.
- `REAL_WORLD.md` measures the shield on third-party data (CSIC 2010, SecLists), on real CMSs in a lab,
  and next to OWASP CRS on the same requests, with the commands to reproduce every number.
- No independent audit by a security company yet. That is the next step once there is revenue for it.

## Design choices that limit damage

- The shield fails open on its own internal errors by default, so a shield bug cannot take a site
  down. Set `fail_open=False` if you prefer to refuse such requests.
- Without `--test`, code proposed by the AI engine is only parsed and compiled, never run. With
  `--test`, your test command runs against the candidate in a temporary copy of the project; use it in
  CI or a container. The real file is written only after every gate passes, and never with `--dry-run`.
- AI proposals are limited to the one function they were given, allow-listed imports that cannot
  shadow builtins, and no capabilities the original code did not already use.
- Secrets (site keys, the Telegram token, the AI key) live in the Edge home folder or the environment,
  never in the repository or in alerts.
