# Changelog

Each section is the release notes for its tag. The major tag (`v1`) used by the GitHub Action points
at the latest `v1.x.y`.

## v1.13.0

- **"Protected" seal** (`aegis/edge/badge.py`). Every protected domain answers `/_aegis/badge.svg` (a small
  dark badge: shield, brand, "protection on") and `/_aegis/verify` (the site, the protection state, attacks
  stopped in 30 days, whether the site answers; no addresses, paths or payloads). Both come from the edge
  on the site's own domain, so a copied badge leads nowhere on a site Aegis does not protect. The page links
  to the company site (`landing_host`, or the GitHub Pages copy). `/badge <site>` sends the HTML snippet.
- Landing: the seal in the cabinet list.

## v1.12.0

- **Second lock on the admin area** (`aegis/edge/gate.py`, off until `/gate <site> on` in Telegram). Admin
  pages (by CMS: `/wp-admin/`, `/bitrix/admin/`, `/admin/`, `/administrator/`) need a device pass the edge
  signed (HMAC with `AEGIS_HOME/gate.key`, bound to the site and the device, HttpOnly, Secure, SameSite=Lax,
  30 days, and revocable: `/gate <site> forget`). A browser without one gets a waiting page with a 6-letter
  code; the owner and the site's chats get the device ("Chrome on Windows"), its address and `/allow CODE` or
  `/deny CODE`. Approved: the page reloads by itself with the pass. WordPress's login page, `admin-ajax.php`,
  `admin-post.php`, `load-styles.php`, `load-scripts.php` and static files stay open; a reload reuses the
  same request; five requests per address per 15 minutes; a stranger's chat cannot approve; it cannot be
  turned on for a site with no chat to approve in. `/gate <site>` lists the devices; the monitoring room
  shows the lock and their count.
- Landing FAQ: "What if the admin password is stolen?", also in the structured data.

## v1.11.0

- **Leaked passwords at sign-in** (`aegis/edge/passwords.py`, on by default, `breach_check = false` in
  settings). WordPress (`log`/`pwd`), Bitrix (`USER_LOGIN`/`USER_PASSWORD`), OpenCart and other sign-in forms
  are recognised on their way to the site; only a successful sign-in (WordPress's logged-in cookie, or a
  redirect away from the login page that sets a cookie) is checked. The password's SHA-1 is computed in memory
  and the first 5 of 40 hex characters go to `api.pwnedpasswords.com/range/` with padding; the match is made
  locally. A leaked password: a Telegram warning to the owner and the site's chat, once a week per account,
  with how many times it was seen, and an item in the monitoring room until a sign-in with a clean password.
  Answers are cached for a day; the site receives the form unchanged.
- Landing FAQ: "Do you see my admin passwords?", also in the structured data.

## v1.10.0

Two defenses SMB WAFs do not usually have: deception for scanners, and the visitors' own browsers as
witnesses of what the pages load.

- **Traps** (`aegis/edge/traps.py`, on by default, `traps = false` per site). The edge answers the files
  scanners hunt for (`/.env*`, `/wp-config.php.bak`, `/.git/config`, `/backup.sql`, `/.aws/credentials`...)
  and a private folder it adds to the site's `robots.txt` (`Disallow: /backup-1f3a9c/`, which search engines
  obey) with believable fakes: a Laravel-style `.env`, a `wp-config.php`, a git remote with a token, a SQL dump
  with an admin password. The values are canaries, unique per site, derived from a key in
  `AEGIS_HOME/traps.key`. Opening a decoy bans the address for six hours here and, in block mode, on every
  site (shared immunity); a canary that later appears in a login form, Basic auth, a query or a cookie, from
  any address and on any site, is blocked and reported with the address and file it was stolen from. Learning
  sites record and do not ban. Alerts in Telegram, events in the monitoring room.
- **Script watch** (`aegis/edge/scripts.py`, on by default, `scripts = false` per site). HTML pages get
  `Content-Security-Policy-Report-Only: script-src 'self' 'unsafe-inline' 'unsafe-eval' ...; report-uri
  /_aegis/csp` unless the site sends its own report-only policy. Nothing is blocked; browsers report each
  outside script domain, including scripts injected at runtime. The first 7 days are the baseline; after that
  a new domain becomes an alarm once two different networks (/24, /48) have reported it, so one forged report
  cannot raise it. Reports must name a page of the same site, 60 per minute per address, 16 KB at most.
  `/scripts <site>` and `/trust <site> <domain>` in Telegram; a table and alerts in the monitoring room.
- The gateway has two hooks for the edge: `decoys` (before the shield) and `on_headers` (response headers).
- Monitoring room: trap catches and stolen-password attempts in the log and the key figures, the script
  inventory, and new scripts in the attention list. The demo shows them from a real run.
- Landing: three new cards (traps, script watch, the agent).

## v1.9.0

A third language: JavaScript on Node.js (Express, Koa, Fastify, Hono, Next.js API routes).

- **`aegis scan` and `aegis fix` read `.js`, `.mjs` and `.cjs`** with Aegis's own lexer (template literals with
  nested `${}`, regular expressions told apart from division, comments, shebangs). Request data is followed
  from `req.query/body/params/cookies/headers`, Koa's `ctx`, Hono's `c.req`, `searchParams.get()`,
  `formData.get()` and Lambda's `event`, through variables and destructuring, until a sanitizer that suits
  the sink. `node_modules`, build output, front-end folders and minified files are skipped.
- **Fixed automatically**, each fix checked with `node --check` (as a module when the file imports or
  exports), a re-scan (the hole is gone, nothing new) and the project's tests when given: SQL becomes
  placeholders and a parameter list, with the driver's own style (`?` for mysql, mysql2, sqlite3, knex; `$1`
  for pg, postgres.js and Prisma's `*RawUnsafe`), `LIKE '%${q}%'` becomes one value and `LIMIT` a number;
  `exec` becomes `execFile` with an argument list (and `execFile` is added to the import); HTML responses
  escape each request value; file paths keep only the file name; MongoDB queries turn request objects into
  text, so operator injection stops while numbers and strings stay as they were; `eval` becomes
  `JSON.parse`. A table or column name from the request, shell pipes and quotes, an unknown database driver,
  `new Function`, `vm`, SSRF and open redirects go to a human with advice.
- **The agent fixes Node.js sites too**: it watches `.js` files, prepares the same checked fixes, applies them
  on `/fix` and checks them with `node --check` after writing.
- Precision check: npm's own source and its 953 bundled files lex without an error and give one report.

## v1.8.0

The client sees everything, and the shield and the code fixer finally work together.

- **Monitoring room** (`/_aegis/c/<token>/soc`, linked from the cabinet). A SOC-style console that refreshes
  itself every 15 seconds: what needs attention first (a site down, a suspicious file, a hole being attacked
  with its fix ready, siege mode, learning), attacks by the hour for 24 hours and by the day for 30 with
  requests on a second scale, attack types, the addresses that attack (click one to filter the log), the
  pages they attack, and the event log with filters, search and CSV export. Each event opens with the
  payload as sent, where it was (address, body, path; parameter), the score and the signals that caught it.
  Data at `/_aegis/c/<token>/api`. Only the client's own sites; the page may only talk to its own server.
- **Public demo** (`docs/shield/soc/`, built by `scripts/build_soc_demo.py`): real attacks from the benchmark
  sample, scanners, password guessing and a web-shell upload through a real edge, plus a real agent run. The
  page says what is arranged: event times spread over a day, 30-day volumes generated.
- **Agent on the client's own server** (`aegis agent init / run / status / rollback`; key from
  `aegis edge agent-key <site>`). Every 5 minutes it remembers each PHP file by size, time and hash and checks
  new and changed ones for web-shell signs (code run from a request, eval of decoded text, request-named
  functions, `/e` regexes, known shell names); any PHP file in an upload folder is reported. It reads the
  site's own code (not WordPress core, Bitrix modules or vendor/) with the PHP scanner and prepares fixes the
  way `aegis fix` does, writing nothing. It posts its report to the edge (`/_aegis/agent/sync`, outbound only)
  and gets back the attacks the shield stopped: a fix whose file reads the attacked parameter is marked
  "attacked now" and announced at once. `/fix <site> <id>` in Telegram (the owner or the client's own chat)
  applies it: only the agent's own proposal, only if the file is unchanged since, with the original kept and
  `php -l` after writing. `/unfix` or `aegis agent rollback` returns the original. `/code <site>` lists
  everything. The edge sends only ids, so even a compromised edge cannot make the agent write code it did not
  compute and check itself. `--no-apply` makes it report only.

## v1.7.0

The backend goes on one server in Kazakhstan: the company website, the free check and requests from it run on
the edge itself, installed by one command.

- **The website on the edge.** `aegis edge init --landing-host shield.kz` serves the landing (baked into the
  image from `docs/shield`) on `shield.kz`, redirects `www.` to it, and gets its certificate through the same
  on-demand TLS as client sites. Hidden files and anything outside the folder are never served.
- **The free check runs live.** `POST /api/check` on the website or panel host runs the passive check
  (`aegis check`): ordinary GET requests to the home page, the CMS login page and plain HTTP. Connections go
  only to ports 80/443 of public addresses, and to the address that was checked, so the form cannot be aimed
  at the server's own network, not by a private IP, a name that resolves to one, DNS rebinding or a redirect.
  Five checks a minute per visitor, four at a time. The landing shows the report in place: grade, CMS,
  certificate, each finding with its fix, and which ones the shield closes without changes to the site.
- **Requests from the website.** `POST /api/lead` keeps the request in `leads.jsonl` and passes it on: with
  `--signup approve` it becomes a connection request (`/approve shop.kz` in Telegram, with the check's grade),
  otherwise a message to the owner. A hidden field catches bots; three requests per 10 minutes per visitor.
  Other copies of the landing (GitHub Pages) may call both endpoints when listed in `site_origins`; when the
  server cannot be reached, the form falls back to a ready message for Telegram.
- **One-command install** (`deploy/install.sh`, Ubuntu 22.04/24.04, Debian 12): Docker, a firewall with only
  SSH (including a custom SSH port), 80 and 443 open, automatic security updates, swap on small servers,
  Caddy and the edge, daily backups of the data folder kept for 14 days, and an `aegis` command on the server.
  Run it again to update. The Telegram token goes in through `AEGIS_TELEGRAM_TOKEN`, so it is not in the shell
  history or the process list; `aegis edge init` reads the same variable.
- **Hosting notes** (`deploy/HOSTING.ru.md`): why everything runs on one VPS in Kazakhstan (personal data law,
  the .kz zone's rule that the server is in Kazakhstan, GitHub Pages and Vercel Hobby not being for commercial
  services), what to buy and what it costs, what a server holds, backups, and costs by stage.
- The passive check takes `connect=` for one call (a context variable), so the website's guard never leaks
  into other checks in the same process. `.dockerignore` keeps the build context to what the image uses.

## v1.6.0

Closing the gaps a fresh benchmark found, and the client's side of the service: a cabinet, invoices and
self-service connection.

- **A fresh benchmark, measured before any work.** The PayloadsAllTheThings intruder lists, minus every
  payload SecLists already holds (24,361 requests, `compare_crs.py --patt`). Before v1.6 Aegis caught 35.1%
  of them, OWASP CRS 87.8% (level 1) and 91.5% (level 2). Each list is split in two by a hash of the payload:
  misses in one half were read, the other half never was. Both halves are reported.
- **Traversal the way old and lax decoders read it.** The hole was encoded path traversal (dotdotpwn:
  27.9% against CRS's 87%): overlong UTF-8 (`%c0%af`, `%e0%80%ae`, up to six bytes, and IIS's low-six-bits
  reading of `%c1%af`), `%u` with slash look-alikes (`%u2215`, `%u2216`, IIS best-fit `%uEFC8`, `%uF025`),
  double-nibble escapes (`%%32%%66`), broken escapes an old decoder still turns into a slash (`%c0%qf`),
  literal `0x2f`, `?` and control bytes in place of dots. A separate "path skeleton" carries these, read
  only by the traversal signatures and the CRS file lists, so nothing else sees the guesses. On the blind
  half: 35.5% → 97.9%. CSIC's 72,000 normal requests: still 0 flagged.
- **More probes.** Column counting and true/false probes that end in a comment (`ORDER BY 3--`,
  `WHERE 1=1 AND 1=0--`), shellshock, reverse shells (`nc -e /bin/sh`, `/dev/tcp/...`), web-shell drops
  (`<?php system($_GET[...])`), Windows commands after a separator (`netsh`, `wmic`, `schtasks`, ...), PHP
  complex syntax (`{${phpinfo()}}`).
- **Two SecLists XSS lists moved to tuning.** Their misses were read for v1.6: 1,171 of the 1,391 lines of
  XSS-With-Context-Jhaddix are names, authors and descriptions, not payloads (on its 220 payload lines Aegis
  catches 75.0%, CRS 75.9% and 91.4%), and the Mario list is mostly harmless HTML that Aegis lets through on
  purpose. Rule kept: a list whose misses were read is no longer called held out.
- **Client cabinet** (`/_aegis/c/<token>` on the panel host or any protected domain; `/cabinet` in Telegram,
  `aegis edge client link`). Every site of one client on one page: mode, whether it answers, attacks today
  and over 30 days with a daily chart, the latest stopped requests, PDF reports, the invoice and what is paid.
  Read-only, locked down (CSP `default-src 'none'`, `no-store`, `no-referrer`, no framing); a new link
  cancels the old one. A "get alerts in Telegram" link joins the client's chat to all their sites.
- **Billing without moving money.** `clients.json` keeps plan, price and paid-until; `/paid shop.kz [months]`
  and `aegis edge client pay` record a payment; invoices («Счёт на оплату», amount in words, seller details
  from `aegis edge seller`) print to PDF from the browser. Reminders go to the client 7, 3, 1 and 0 days
  before the end, and to the owner 1, 7, 14 and 30 days after; protection is never switched off by itself.
- **Self-service connection** (`signup = approve | auto`, off by default): a form on the panel host; the
  address the domain points to becomes the origin, internal addresses are refused, the owner approves with
  `/approve shop.kz`, the site starts in learning mode and the request page checks the DNS change itself.
  Five requests an hour per address, fifty pending at most.
- **Fake fixes are rejected** (a lesson Team Atlanta published after winning DARPA's AIxCC): a patch that
  stops the exploit by swallowing every exception, returning or raising before the function works, or
  deleting most of it fails the new `genuine` gate, and the AI gets the reason back.
- **Detection quality gate in CI** (`tests/test_quality_gate.py`): the frozen attack and benign sets and
  621 payloads from the studied half of the fresh lists, with floors per class in both engine modes.
- **Security headers on the edge**, as managed WAFs do: pages get `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: strict-origin-when-cross-origin` and `X-Frame-Options: SAMEORIGIN` when the site sends
  none (never overriding its own; no frame guard when a CSP sets `frame-ancestors`); `X-Powered-By`,
  `X-Powered-CMS` and framework banners are dropped, `Server` loses its version. nosniff only where the
  type is already right, so a script served as `text/plain` keeps working. On by default;
  `aegis edge add --no-harden` for a site whose pages other domains embed. `aegis check` now says which of
  its findings the shield fixes by itself.
- **PHP: scan and fix** (`aegis scan`, `aegis fix`; needs `php`). WordPress themes and plugins and Bitrix
  components are read with PHP's own tokenizer; request data ($_GET … $_SERVER request parts, Bitrix
  `$request->getQuery()`, `filter_input`) is followed per function through assignments, `.=`, list(),
  foreach, conditions and interpolation, through known string functions only, until a sanitizer that suits
  the sink (case-insensitive: `esc_sql`, `$DB->ForSql`, `htmlspecialcharsbx`, `escapeshellarg`, `intval`,
  casts, whitelist `preg_replace`). Compared or tested values (`$x === 'a'`, `$x ? … : …`, `isset`) do not
  flow; array elements are tracked by key. Fixes, each checked with `php -l`, a re-scan and the tests:
  `htmlspecialchars` for echo/print/`<?=`, `escapeshellarg` (replacing the old quotes), `esc_sql` /
  `$DB->ForSql` / `mysqli_real_escape_string` inside SQL quotes and `intval` after `=`/`IN (`/`LIMIT`,
  `['allowed_classes' => false]` for `unserialize`. Inclusion, file access and eval are escalated with advice.
  On a real WordPress 6 and 1C-Bitrix 26 install (11,937 files, 11 s): one finding.
- **Numbers-only learned profile** on the edge (`learn_types`, on by default): the learning week also
  notes which fields always arrive as numbers; SQL or shell syntax in such a field is then stopped
  (`?id=5 OR 1=1`, `?id=1 ORDER BY 3`, `?page=2;id`), the quote-less injection a signature must let pass in
  text fields. New fields, symbols or longer values say nothing in this mode. CSIC: 0 of 36,000 normal test
  requests flagged; attack-syntax requests 77.3% → 78.3%.
- **WebSocket** is proxied: the handshake is inspected like any request (and signed for the origin lock),
  then the connection is relayed both ways; 16 per address, 512 per server, closed after 10 idle minutes.
  Other upgrades still get 501.
- The gateway no longer sends the origin a `Content-Type: text/plain` the client never sent (wsgiref
  invents it for requests without a body).
- Windows: the intel refresher no longer reads a just-written file as slightly from the future.

## v1.5.0

The weak spots, faced: floods of traffic, borrowed experience, caching, trust, and numbers that can be
compared with the reference WAF.

- **Cloudflare in front of Aegis** (`aegis edge cloudflare on|off|refresh|status`). The free plan absorbs
  volumetric DDoS and serves assets from its network. Aegis ships Cloudflare's published networks and
  trusts `X-Forwarded-For` only from them, stepping left through Cloudflare hops, so visitors are still
  told apart and an address cannot be forged around Cloudflare. `--only DOMAIN` refuses requests that skip
  Cloudflare (403 before any work); `caddyfile --cloudflare` makes Caddy trust the same networks;
  `status --firewall` prints rules that close 80/443 to everyone else (the `DOCKER-USER` chain for Caddy in
  Docker, which skips ufw, and ufw otherwise).
- **Borrowed threat intelligence** (`aegis edge intel refresh|status`). Spamhaus DROP (on by default: only
  hijacked and criminal networks) and FireHOL level1 (opt-in), refreshed every 12 hours, looked up by
  binary search over merged ranges; listed networks get 403 before any other check.
- **Static cache.** CSS, JS, images and fonts that the site itself marks cacheable (`max-age`, `Expires`
  or `Last-Modified`) are served from memory, shared by all sites, for at most 5 minutes (`cache_seconds`
  per site, `cache_mb` for the server, `cache = false` to opt a site out). Never kept: pages and anything
  the response guard reads, answers with `Set-Cookie`, `private` / `no-store` / `no-cache`, `Vary` other
  than `Accept-Encoding`, requests with `Authorization` or `Range`. A reload goes to the origin and
  refreshes the copy; `If-None-Match` and `If-Modified-Since` get 304 from memory. Hits carry
  `X-Aegis-Cache: HIT`.
- **Faster path.** Keep-alive connections to the origins (idle at most 4 s, retried once only for
  GET/HEAD/OPTIONS when a reused connection turns out dead) and a cache of verdicts for repeated short
  values: one request costs about half as much CPU.
- **Script-context XSS.** Values are also read the way a script engine and a stylesheet read them (JS
  escapes `\u0065` / octal / `\x`, CSS escapes and comments, UTF-7, the US-ASCII high-bit trick) and new
  signals cover payloads that need no tag: quote breakouts into `alert(`, `top['al'+'ert'](1)`,
  `[].filter.constructor(...)`, `(alert)(1)`, `` alert`1` ``, CSS `expression()`. A handler now has to
  start an attribute (no more `<a href="/?online=1">` false alarm). Measured before and after on XSS lists
  never looked at: 26% -> 30% (honestly still behind CRS here, see below).
- **Deterministic scoring.** The OWASP CRS file/shell lists and the libinjection second opinion used to
  stop at the first decoded form of a value that matched, and Python orders sets differently in every
  process: the same request could be judged differently after a restart. Every form is read now and the
  strongest hit counts.
- **Fewer false alarms in support forms:** a value that starts with a SQL statement ("SELECT * FROM table
  is a SQL command") breaks out of no quote and no number, so libinjection's word alone no longer blocks it.
- **Aegis next to OWASP CRS** (`benchmarks/compare_crs.py`, `benchmarks/crseval/`): CRS 4.25 in Coraza 3.8
  and Aegis on the same 123,000 requests. False alarms on 72,000 normal CSIC requests: Aegis 0, CRS level 1
  6, level 2 2,990. Attacks caught: 61% / 52% / 66%. Lists never tuned on: 60% / 64% / 72%. Time per
  request on one core: 0.41 ms (0.75 ms without the verdict cache) / 2.0 ms / 3.3 ms.
- **Honest held-out sets.** The XSS lists studied for this release moved to the tuning section of
  REAL_WORLD.md; new held-out XSS lists replace them (lists that mostly repeat a tuning list left out).
- **Trust.** SECURITY.md rewritten: private reporting, response targets, safe harbour, scope, and what
  Aegis does not protect against; `docs/.well-known/security.txt` (RFC 9116); a "How to check us" section
  in the README, the client landing page and the sales kit.
- Both labs re-run with the cache on: WordPress 21/21, 1C-Bitrix 17/17, 0 requests refused (the labs' PHP
  server sends no caching headers, so nothing was cached there). A PHP-open-tag signal tried in this
  release blocked a Bitrix admin saving a page and was taken out.

## v1.4.0

Aegis Edge closes the ways around it, reads the site's answers, and is measured on a real 1C-Bitrix shop.

- **Origin lock and site connectors.** Aegis signs every request it forwards (HMAC per site).
  `aegis edge connector` writes a PHP connector: WordPress mu-plugin, Bitrix (dbconn.php + init.php), or
  a generic file for any PHP site. The site then refuses requests that did not come through Aegis, sees
  the visitor's real IP, and gives editors a signed pass, so a forged "signed in" cookie relaxes nothing.
  `--verify` checks it from Aegis' side. Firewall rules for VPS clients are printed too.
- **Response guard.** Aegis reads the start of every text answer (gzip and deflate too). A database
  error after a request with SQL syntax is a confirmed injection point: the answer is replaced and that
  field on that page is closed (digits only, or no quotes), kept across restarts, with a Russian alert on
  what to fix. Leaked system files and web-shell output are replaced and the address banned at once.
  PHP warnings are reported, never blocked.
- **libinjection** (BSD-3, vendored C, `aegis build-engine`) as a second SQLi/XSS opinion, and **OWASP
  CRS phrase lists** (Apache-2.0) for system files, restricted files and shell programs, used only where
  a value is a file path. CSIC 2010: still 0 of 72,000 normal requests flagged; held-out LFI lists
  81% -> 92% and 94% -> 98%; quick-SQLi 70% -> 94%; XSS-RSNAKE 72% -> 91%.
- **Shared immunity.** An address banned on one site is banned on every site of the server for the same
  time; learning sites do not contribute; a client's /unban pardons only their site.
- **Siege mode.** A proof-of-work gate (the idea of Anubis): visitors pass in about a second (under four
  with the CPU slowed 4x like a budget phone), bots without a browser never; payment callbacks, 1C
  exchange and cron are exempt. Telegram `/siege`, or automatic above 1,800 requests a minute. It taxes a
  bot that hashes natively rather than stopping it; rate limits and bans still apply behind it.
- **Site guard.** Every 5 minutes: is the site up, did a script from a new outside domain appear (card
  skimmers), an obfuscated loader, SEO spam, a defacement. First look and learning only record.
- **Failover.** `aegis edge watchdog` on a second machine: if Aegis stops answering, it opens the
  connectors with a signed token and points the sites' CNAME targets at their own servers (Cloudflare API
  or any command), then back when Aegis returns. `aegis edge failover-export` writes its config.
- **Real 1C-Bitrix lab** (26.150 Enterprise for PostgreSQL, online-shop solution, installed by its own
  wizard in Chrome): shoppers and staff, block mode, preset and connector: 17/17 steps, 0 requests
  refused, including the checkout, the SQL console and the PHP command line. Known Bitrix attacks all
  refused; forged admin post 403; straight to the shop's server 403.
- **WordPress lab re-run with the connector:** 21/21 steps, 0 refused; forged editor post refused by
  Aegis (403) instead of WordPress (401); SecLists LFI 84% -> 89%, SQLi 67% -> 71%.
- **Fixes:** the gateway and test servers no longer do a reverse DNS lookup when binding (stalled CI on
  macOS); visitors never see X-Aegis-* headers.
- **Outside review, round 5** (REVIEW.md): 14 findings closed before release. The ones that matter most:
  an echoing search page could get a visitor banned on every site; a leaked origin signature opened any
  URL for five minutes (now bound to method and URI); the failover flag could be forged on shared
  hosting; PHP's renaming of `user.id` to `user_id` walked past field rules; one client could exhaust
  the server's threads (now 48 in flight per address); the siege proof-of-work is 18 bits with a pass
  worth 300 pages. Both labs re-run afterwards: WordPress 21/21, Bitrix 17/17, 0 refused; CSIC 2010
  still 0 of 72,000 normal requests flagged.

## v1.3.0

Aegis Edge: a protection service for client websites, measured on a real WordPress.

- **Aegis Edge.** One server protects many sites: the client changes DNS, Caddy issues HTTPS
  certificates on demand (only for domains Aegis knows), Aegis applies the site's CMS preset and
  forwards to the client's real server, keeping the public Host and using the site name for TLS.
  New sites start with a 7-day learning period. `aegis edge add/list/pause/resume/remove/origin-test/
  serve/report/caddyfile`; changes apply without a restart.
- **CMS presets** (WordPress, 1C-Bitrix, OpenCart, generic): fields where a signed-in editor writes
  markup; virtual patches (CVE-2022-27228 and html_editor_action.php on Bitrix, PHP in upload folders,
  xmlrpc multicall, user enumeration, backups, known backdoors); login flood cut per address with 429
  while the rest of the site stays open; per-address page rate limit.
- **Telegram bot** in Russian: alerts to the owner and the client (repeats folded), /status /report
  /pause /resume /unban; strangers only learn their chat id.
- **Monthly PDF report** for the client with advice chosen from what happened on that site; per-day
  stats; 90-day retention; payloads masked (passwords, tokens, cards, e-mails, Kazakhstani phones).
- **`aegis check`**: passive site check in Russian with a one-page PDF for prospective clients.
- **Signatures**: quote tautologies, IN-lists, `\xNN` and hex/UTF-16 literals, SQL function chains,
  EXEC(@var), Windows and Unix system paths. CSIC 2010: still 0 of 72,000 normal requests flagged;
  held-out LFI lists 70% -> 81% and 91% -> 94%.
- **Measured on a real WordPress** (Chrome, block mode): 0 wrongful blocks in 2,247 requests of owner
  and visitor work; +2.5 ms per page; ~750 requests/s on 2 vCPU.
- **Fixes**: an outside review (REVIEW.md round 4) found a skip-path tunnel, forgeable WordPress
  patch exemptions, spoofable X-Forwarded-For, dropped chunked bodies and no client timeout: all fixed
  and re-tested on the WordPress lab. Also: the gateway announced `Server: WSGIServer/0.2 CPython/3.x`; a reload could answer
  "unknown host" for a changed site for a moment.
- **Selling it**: deploy kit (Docker, Caddy, systemd), Russian runbook, sales kit, client landing page.

## v1.2.0

Second outside review closed, real traffic before every patch, and a learned model of normal traffic.

- **Canary.** Before an `auto` heal goes live, the patched app runs as a copy on a free port and
  recorded real requests are replayed against it and the live app. A patch that turns a 200 into an
  error, or changes a page beyond recognition, is held as a proposal.
- **Learned traffic profile** (positive security model). Per endpoint: parameters, characters,
  lengths, numeric fields. On CSIC 2010 it raises caught anomalies from 30% to 72% (84% with strict
  paths) at 2 false alarms in 36,000 normal requests. Off by default; `range --learn N` or
  `learn = N` in the gateway config.
- **Cross-module taint.** Request data is followed into helpers in other files; found a real path
  traversal in vulpy's `libapi.keygen`.
- **Spending guard for Claude.** A per-run budget (default $0.25, `--ai-budget`), a total cap across
  runs (`AEGIS_AI_TOTAL_BUDGET`), worst-case check before each request, real cost recorded after.
- **Gateway dashboard** answers only on this machine or with `--dashboard-token`.
- **Shield, from the second review:** repeated parameters are reassembled (HPP bypass closed); every
  signature bounded and long values scored in windows (60 KB worst case 15 s → 81 ms, timed in CI);
  oversized untyped bodies refused, one policy for WSGI and ASGI.
- **Portability:** CI green on Linux, macOS and Windows with Python 3.10 to 3.13; `[tool.aegis]` in
  `pyproject.toml` is read on 3.10 too (via `tomli`).

Signatures alone still raise 0 false alarms on 72,000 real requests (CSIC 2010 normal traffic and
SecLists). Details: README, REAL_WORLD.md, REVIEW.md.

## v1.1.0

First public release.

- Scanner: AST taint analysis, 11 rules (SQL injection, command injection, path traversal, SSRF,
  XSS, SSTI, unsafe deserialization and more), SARIF, HTML, JSON and text reports.
- Patcher: deterministic fixes behind verification gates (parse, re-scan, tests); Claude fixes and
  triage behind the same gates.
- Shield: WSGI/ASGI runtime protection with normalisation and streamed multipart inspection.
- Healer: an attack the shield blocks leads to the vulnerable line, a verified patch and a report.
- Aegis Gateway and Range: one server in front of several real apps, attacked by sqlmap and commix.
- GitHub Action, pre-commit hook, benchmarks with held-out sets.
