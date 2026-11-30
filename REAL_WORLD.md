# Aegis Shield on real, third-party data

Nothing below was written by the Aegis authors. Reproduce with `python benchmarks/realdata.py --csic ... --seclists ... --markdown REAL_WORLD.md`.

Since v1.4 the shield adds libinjection (the tokenizer ModSecurity uses for SQLi/XSS) as a second
opinion and OWASP CRS phrase lists for system files, restricted files and shell programs (used only where
a value is a file path). v1.5 reads values the way a browser's script engine does (`al\u0065rt`, octal
escapes, CSS escapes and comments, UTF-7) and adds script-context signals (`'-alert(1)-'`, `top['al'+'ert']`).
Section 7 runs the same requests through OWASP CRS, the reference open-source rule set. v1.6 adds a fresh
set from PayloadsAllTheThings, measured before the work and split into a studied and a blind half (7b), and
reads encoded path traversal the way old and lax decoders do.

## 1. CSIC 2010: false alarms on 72,000 normal requests

HTTP DATASET CSIC 2010 (Spanish National Research Council): traffic to an e-commerce app with Spanish
names, addresses, passwords and product names. The training half was used to check new signatures for
false alarms. **The test half was never looked at while tuning.**

| Set | v1.0 (before) | Now |
| --- | --- | --- |
| Normal, training (36,000) | 0 flagged | **0 flagged** |
| Normal, test (36,000, held out) | 0 flagged | **0 flagged** |
| Inspection time per request | | median 83 µs, p99 716 µs (repeated short values reuse their verdict) |

## 2. CSIC 2010: 25,065 anomalous requests

CSIC labels a request anomalous for many reasons, not only injections. Aegis splits them by what is
anomalous (labels derived from the normal training set). These requests were used while tuning, so
the "now" column is not a held-out number.

| What is anomalous | Requests | v1.0 | Now |
| --- | --- | --- | --- |
| attack syntax in a value | 5,542 | 57.1% | **77.3%** |
| backup / config file probe | 5,508 | 0.0% | **45.0%** |
| renamed parameter | 7,038 | 0.0% | **0.0%** |
| unusual value, no attack syntax | 6,977 | 11.8% | **12.0%** |
| **All anomalous** | 25,065 | 15.9% | **30.3%** |

"Renamed parameter" and "unusual value" requests mostly carry no attack syntax (`idA=2` instead of
`id=2`, a password that is merely odd). Catching those needs a model of the app's normal traffic, which
is anomaly detection, not signatures. Aegis does not try, so it does not block real users for them either.

## 2b. CSIC 2010 with a learned traffic profile

Signatures only know attack syntax. With `learn=N` the shield also learns, per endpoint, which
parameters arrive, which characters each one holds and how long it gets, then flags what is unusual
(a positive security model). Here it learned the 36,000 requests of the **training** half and was then
judged on the **test** half and on the anomalies, which it never saw.

| | Signatures only | + learned profile | + strict paths |
| --- | --- | --- | --- |
| Normal test requests flagged (of 36,000) | 0 | **2** | **2** |
| attack syntax in a value | 77.3% | **92.1%** | **92.1%** |
| backup / config file probe | 45.0% | **45.0%** | **100.0%** |
| renamed parameter | 0.0% | **100.0%** | **100.0%** |
| unusual value, no attack syntax | 12.0% | **49.6%** | **49.6%** |
| **All anomalous (25,065)** | 30.3% | **72.1%** | **84.2%** |

CSIC is a closed, generated shop, which is the best case for a learned profile: every legitimate page and
parameter shows up during learning. A real site changes, so the profile is per app, kept on disk, and
relearned after deploys; password fields keep their relaxed threshold, and tracking parameters
(`utm_*`, `fbclid`…) are ignored. `strict_paths` suits APIs and closed apps, not sites that add pages often.

The managed edge uses a narrower mode, `profile_types`: only fields that were always numbers are judged,
and only for SQL or shell syntax in them, which is where an injection needs no quote. Learned the same way:
**0** of the 36,000 normal test requests flagged; attack syntax in a value 77.3% → **78.3%**; nothing else
changes (renamed parameters and unusual values are left to the full profile).

## 3. SecLists payload lists used while tuning

Misses in these lists were studied, so these numbers are an upper bound. The XSS lists from XSS-OFJAAAH down were held out until v1.5; their misses were studied for v1.5, so they are here now. XSS-Vectors-Mario and XSS-With-Context-Jhaddix moved here in v1.6 (section 7b).

| List | Class | Payloads | Before | Now |
| --- | --- | --- | --- | --- |
| Generic-SQLi.txt | sqli | 268 | 47.4% (v1.0) | **69.8%** |
| quick-SQLi.txt | sqli | 77 | 70.1% (v1.0) | **93.5%** |
| sqli.auth.bypass.txt | sqli | 96 | 100.0% (v1.0) | **100.0%** |
| Generic-BlindSQLi.fuzzdb.txt | sqli | 42 | 97.6% (v1.0) | **97.6%** |
| SQLi-Polyglots.txt | sqli | 3 | 100.0% (v1.0) | **100.0%** |
| MySQL-SQLi-Login-Bypass.fuzzdb.txt | sqli | 8 | 62.5% (v1.0) | **62.5%** |
| XSS-Jhaddix.txt | xss | 110 | 92.7% (v1.0) | **100.0%** |
| XSS-BruteLogic.txt | xss | 114 | 92.1% (v1.0) | **97.4%** |
| XSS-Cheat-Sheet-PortSwigger.txt | xss | 6,047 | 100.0% (v1.0) | **100.0%** |
| XSS-Polyglots.txt | xss | 14 | 100.0% (v1.0) | **100.0%** |
| XSS-OFJAAAH.txt | xss | 2,976 | 78.8% (v1.0) | **92.4%** |
| XSS-Bypass-Strings-BruteLogic.txt | xss | 17 | 5.9% (v1.0) | **94.1%** |
| XSS-EnDe-evation.txt | xss | 207 | 25.6% (v1.0) | **49.3%** |
| XSS-payloadbox.txt | xss | 2,690 | 78.3% (v1.0) | **92.0%** |
| XSS-RSNAKE.txt | xss | 74 | 66.2% (v1.0) | **94.6%** |
| xss-without-parentheses-semi-colons-portswigger.txt | xss | 8 | 100.0% (v1.0) | **100.0%** |
| XSS-Somdev.txt | xss | 22 | 100.0% (v1.0) | **100.0%** |
| LFI-Jhaddix.txt | path_traversal | 930 | 28.4% (v1.0) | **90.0%** |
| command-injection-commix.txt | command_injection | 8,262 | 100.0% (v1.0) | **100.0%** |
| UnixAttacks.fuzzdb.txt | command_injection | 512 | 38.1% (v1.0) | **44.9%** |
| XSS-Vectors-Mario.txt | xss | 275 | 53.1% (v1.5 before) | **56.0%** |
| XSS-With-Context-Jhaddix.txt | xss | 1,391 | 11.6% (v1.5 before) | **13.5%** |

## 4. SecLists payload lists held out

Measured once before tuning, then once after. Their misses were never looked at. The XSS lists here were picked in v1.5 to replace the ones that moved up; their "before" (marked \*) is the measurement just before the v1.5 work.

| List | Class | Payloads | Before | Now |
| --- | --- | --- | --- | --- |
| MSSQL.fuzzdb.txt | sqli | 17 | 41.2% (v1.0) | **82.4%** |
| MySQL.fuzzdb.txt | sqli | 6 | 66.7% (v1.0) | **66.7%** |
| Oracle.fuzzdb.txt | sqli | 55 | 92.7% (v1.0) | **94.5%** |
| XSS-EnDe-mario.txt | xss | 52 | 51.9%\* | **86.5%** |
| XSS-EnDe-h4k.txt | xss | 206 | 64.6%\* | **76.2%** |
| XSS-Polyglot-Ultimate-0xsobky.txt | xss | 1 | 100.0%\* | **100.0%** |
| XSS-innerht-ml.txt | xss | 49 | 100.0%\* | **100.0%** |
| LFI-LFISuite-pathtotest.txt | path_traversal | 569 | 62.6% (v1.0) | **98.2%** |
| LFI-linux-and-windows_by-1N3@CrowdShield.txt | path_traversal | 1,156 | 9.3% (v1.0) | **91.8%** |

## 5. Real vulnerable applications from GitHub

Measured 2026-11-23 with `aegis range` (one Aegis Gateway in front of all three apps). Commits are pinned in `aegis/range.py`.

| App | What it is | Aegis findings | Healed live through the gateway |
| --- | --- | --- | --- |
| [DSVW](https://github.com/stamparm/DSVW) | "Damn Small Vulnerable Web" by Miroslav Stampar (author of sqlmap); plain `http.server`, no framework | 8 (6 critical, 2 high) | 3 SQL injections, OS command injection, 2 path traversals: automatic, verified. `pickle` and `exec` go to a human |
| [vulpy](https://github.com/fportantier/vulpy) (`bad/`) | Insecure Flask app with blueprints, by Fabian Martinez Portantier | 7 (SQL injection in a helper module, debug mode) | Login bypass `admin' --`: the sink is in `libuser.login`, one call away from the route `/user/login`; Aegis follows the call and patches it |
| VulnShop | Aegis' own demo shop | 13 | 7/7 attack classes |

Things vulpy needed that are not about security: its MFA pages import `pyotp`/`qrcode` (optional in the range), and it passes bytes to `set_cookie`, which current Werkzeug rejects. `aegis range` adds a small compatibility shim for that; it does not change the app's code.

## 6. Real attack tools

Same DSVW, same parameter (`/?id=2`), four setups. Commands and output are in `docs/REAL_TOOLS.md`.

| Setup | sqlmap 1.10 (`--batch --dump`) |
| --- | --- |
| No protection | 4 injection techniques found, `users` table dumped (admin password `7en8aiDoh!`) |
| Behind Aegis Gateway (defaults) | 101/101 requests blocked (scanner user-agent, then auto-ban); "not injectable" |
| Behind the gateway, sqlmap evading (`--random-agent --tamper=space2comment --level 3 --risk 2`), auto-ban **off** | 1,168 of 1,204 requests blocked. The 36 that passed were the baseline request and simple probes such as a lone quote (28 caused SQL errors); none extracted data. "Not injectable" |
| After Aegis healed the code, **no shield at all** (`--level 3 --risk 2`) | "not injectable": the hole is gone, not just hidden |

| Setup | commix 4 (command injection, `/?domain=`) |
| --- | --- |
| No protection | injectable two ways; `id` ran as root |
| Behind Aegis Gateway, auto-ban off | "not injectable"; some probe fragments reached the shell and produced errors, none executed |

One false positive was found this way and fixed: at `--level 3` sqlmap sends `Referer: http://127.0.0.1:.../`, and the shield used to score an internal URL in `Referer` as SSRF. Referer and Origin are now excluded from the SSRF class (regression test `test_local_referer_is_not_ssrf`).

## 7. Aegis next to OWASP CRS on the same requests

OWASP CRS 4.25 (the rules of ModSecurity, Coraza and most open-source WAFs) running in Coraza 3.8, at
paranoia levels 1 (the recommended start) and 2, default anomaly threshold, no exclusions. Every request
below went to both engines. Reproduce with `benchmarks/compare_crs.py` and `benchmarks/crseval/`.

| | Count | Aegis | CRS PL1 | CRS PL2 |
| --- | --- | --- | --- | --- |
| **Normal CSIC requests flagged** (false alarms) | 72,000 | **0** | **6** | **2,990** |
| Attacks, every set | 75,680 | 72.9% | 63.8% | 74.2% |
| Attacks without the commix list | 67,418 | 69.6% | 65.3% | 71.1% |
| Held-out lists only (never tuned on) | 2,111 | 92.0% | 93.3% | 97.7% |
| Held-out XSS lists | 308 | 81.8% | 78.9% | 91.2% |
| Fresh lists, studied half | 12,083 | 97.6% | 87.7% | 91.3% |
| Fresh lists, blind half (never read) | 12,278 | 97.9% | 87.8% | 91.7% |
| Time per request, one core | | 0.86 ms (1.19 ms without its verdict cache) | 1.88 ms | 3.13 ms |

Every list and CSIC category:

| Requests | Count | Aegis | CRS PL1 | CRS PL2 |
| --- | --- | --- | --- | --- |
| csic normal | 72,000 | 0 flagged | 6 flagged | 2,990 flagged |
| csic: attack syntax in a value | 5,542 | 77.3% | 58.4% | 71.7% |
| csic: unusual value, no attack syntax | 6,977 | 12.0% | 19.4% | 33.4% |
| csic: backup / config file probe | 5,508 | 45.0% | 44.4% | 44.4% |
| csic: renamed parameter | 7,038 | 0.0% | 0.0% | 8.4% |
| Generic-SQLi.txt (tuning) | 268 | 69.8% | 48.5% | 77.6% |
| quick-SQLi.txt (tuning) | 77 | 93.5% | 85.7% | 96.1% |
| sqli.auth.bypass.txt (tuning) | 96 | 100.0% | 91.7% | 100.0% |
| Generic-BlindSQLi.fuzzdb.txt (tuning) | 42 | 97.6% | 97.6% | 97.6% |
| SQLi-Polyglots.txt (tuning) | 3 | 100.0% | 100.0% | 100.0% |
| MySQL-SQLi-Login-Bypass.fuzzdb.txt (tuning) | 8 | 62.5% | 62.5% | 62.5% |
| XSS-Jhaddix.txt (tuning) | 110 | 100.0% | 100.0% | 100.0% |
| XSS-BruteLogic.txt (tuning) | 114 | 97.4% | 97.4% | 100.0% |
| XSS-Cheat-Sheet-PortSwigger.txt (tuning) | 6,047 | 100.0% | 100.0% | 100.0% |
| XSS-Polyglots.txt (tuning) | 14 | 100.0% | 100.0% | 100.0% |
| XSS-OFJAAAH.txt (tuning) | 2,976 | 92.4% | 95.1% | 97.0% |
| XSS-Bypass-Strings-BruteLogic.txt (tuning) | 17 | 94.1% | 70.6% | 76.5% |
| XSS-EnDe-evation.txt (tuning) | 207 | 49.3% | 55.1% | 62.8% |
| XSS-payloadbox.txt (tuning) | 2,690 | 92.0% | 95.0% | 97.0% |
| XSS-RSNAKE.txt (tuning) | 74 | 94.6% | 98.6% | 98.6% |
| xss-without-parentheses-semi-colons-portswigger.txt (tuning) | 8 | 100.0% | 100.0% | 100.0% |
| XSS-Somdev.txt (tuning) | 22 | 100.0% | 100.0% | 100.0% |
| LFI-Jhaddix.txt (tuning) | 930 | 90.0% | 83.9% | 89.7% |
| command-injection-commix.txt (tuning) | 8,262 | 100.0% | 51.2% | 100.0% |
| UnixAttacks.fuzzdb.txt (tuning) | 512 | 44.9% | 41.0% | 54.5% |
| XSS-Vectors-Mario.txt (tuning) | 275 | 56.0% | 77.1% | 92.0% |
| XSS-With-Context-Jhaddix.txt (tuning) | 1,391 | 13.5% | 16.0% | 29.3% |
| MSSQL.fuzzdb.txt (held out) | 17 | 82.4% | 88.2% | 88.2% |
| MySQL.fuzzdb.txt (held out) | 6 | 66.7% | 66.7% | 66.7% |
| Oracle.fuzzdb.txt (held out) | 55 | 94.5% | 96.4% | 98.2% |
| XSS-EnDe-mario.txt (held out) | 52 | 86.5% | 69.2% | 76.9% |
| XSS-EnDe-h4k.txt (held out) | 206 | 76.2% | 76.2% | 92.7% |
| XSS-Polyglot-Ultimate-0xsobky.txt (held out) | 1 | 100.0% | 100.0% | 100.0% |
| XSS-innerht-ml.txt (held out) | 49 | 100.0% | 100.0% | 100.0% |
| LFI-LFISuite-pathtotest.txt (held out) | 569 | 98.2% | 99.3% | 99.3% |
| LFI-linux-and-windows_by-1N3@CrowdShield.txt (held out) | 1,156 | 91.8% | 94.2% | 99.0% |
| FUZZDB_MSSQL-WHERE_Time.txt (fresh, studied) | 21 | 100.0% | 100.0% | 100.0% |
| FUZZDB_MSSQL-WHERE_Time.txt (fresh, blind) | 19 | 100.0% | 100.0% | 100.0% |
| FUZZDB_MySQL-WHERE_Time.txt (fresh, studied) | 27 | 100.0% | 100.0% | 100.0% |
| FUZZDB_MySQL-WHERE_Time.txt (fresh, blind) | 18 | 100.0% | 100.0% | 100.0% |
| Generic_ErrorBased.txt (fresh, studied) | 75 | 69.3% | 6.7% | 97.3% |
| Generic_ErrorBased.txt (fresh, blind) | 79 | 81.0% | 15.2% | 98.7% |
| Generic_TimeBased.txt (fresh, studied) | 50 | 100.0% | 100.0% | 100.0% |
| Generic_TimeBased.txt (fresh, blind) | 44 | 97.7% | 97.7% | 97.7% |
| Generic_UnionSelect.txt (fresh, studied) | 207 | 100.0% | 100.0% | 100.0% |
| Generic_UnionSelect.txt (fresh, blind) | 214 | 100.0% | 100.0% | 100.0% |
| IntrudersXSS.txt (fresh, studied) | 24 | 100.0% | 100.0% | 100.0% |
| IntrudersXSS.txt (fresh, blind) | 29 | 100.0% | 100.0% | 100.0% |
| XSSDetection.txt (fresh, studied) | 21 | 90.5% | 85.7% | 90.5% |
| XSSDetection.txt (fresh, blind) | 23 | 73.9% | 78.3% | 87.0% |
| xss_alert_identifiable.txt (fresh, studied) | 261 | 100.0% | 100.0% | 100.0% |
| xss_alert_identifiable.txt (fresh, blind) | 265 | 100.0% | 100.0% | 100.0% |
| xss_payloads_quick.txt (fresh, studied) | 17 | 100.0% | 100.0% | 100.0% |
| xss_payloads_quick.txt (fresh, blind) | 17 | 94.1% | 94.1% | 100.0% |
| deep_traversal.txt (fresh, studied) | 332 | 100.0% | 100.0% | 100.0% |
| deep_traversal.txt (fresh, blind) | 345 | 100.0% | 100.0% | 100.0% |
| directory_traversal.txt (fresh, studied) | 31 | 100.0% | 77.4% | 100.0% |
| directory_traversal.txt (fresh, blind) | 35 | 100.0% | 80.0% | 97.1% |
| traversals-8-deep-exotic-encoding.txt (fresh, studied) | 319 | 100.0% | 100.0% | 100.0% |
| traversals-8-deep-exotic-encoding.txt (fresh, blind) | 333 | 100.0% | 100.0% | 100.0% |
| dotdotpwn.txt (fresh, studied) | 10,493 | 98.1% | 87.0% | 90.2% |
| dotdotpwn.txt (fresh, blind) | 10,637 | 98.5% | 87.2% | 90.6% |
| command-execution-unix.txt (fresh, studied) | 10 | 90.0% | 90.0% | 90.0% |
| command-execution-unix.txt (fresh, blind) | 11 | 90.9% | 81.8% | 81.8% |
| command_exec.txt (fresh, studied) | 195 | 67.2% | 80.0% | 92.3% |
| command_exec.txt (fresh, blind) | 209 | 68.4% | 76.1% | 95.2% |

Requests with attack syntax caught by only one of them: Aegis alone 8,404, CRS PL1 alone 991 (both 45,922, neither 6,348).

How to read it:

- **Tuning rows favour Aegis**: its authors studied those misses, the CRS authors never tuned on these lists.
  The held-out rows are the fair comparison.
- **CRS at level 2 catches the most, and flags 4% of normal traffic.** Level 1 is the level CRS itself
  recommends to start with; real deployments then add rule exclusions per CMS, which cost detection.
- **What CRS flags and Aegis lets through on purpose**: HTML that cannot run (`<a href>`, `<img src=http://…>`,
  `<marquee>`), which is ordinary content on many sites, and CSIC values that are unusual but hold no attack
  syntax (a learned profile, `learn=N`, is Aegis' answer to those: section 2b).
- **Same input for both.** CSIC's generator sends `Accept-Charset` on every request; CRS level 2 refuses that
  header outright (rule 920451), so it is removed for both engines (with it, level 2 flags all 72,000).
- **Speed** is Python (Aegis) against Go (Coraza), one process on one core, the whole request inspected. The fresh
  lists are long, heavily encoded values; on the v1.5 set alone (CSIC and SecLists, 123,319 requests) Aegis takes
  0.44 ms (0.72 ms without its verdict cache), as in v1.5.
- **Every set** now includes the fresh lists, so it is not comparable with the v1.5 row (61.1% / 52.4% / 66.1%).
- **Held-out lists** lost two XSS lists in v1.6 (section 4), so that row is not comparable with v1.5 either.

### 7b. Fresh lists: what they showed before v1.6

PayloadsAllTheThings ships its own intruder lists. Every payload that any SecLists Fuzzing file already holds
was removed, which left 24,361 requests (`--patt`; lists of bare event-handler names, JSONP endpoints
and Flash parameters left out, as they are not requests on their own). Measured before any v1.6 work
([data](benchmarks/data/fresh_v16_before.json)):

| Fresh lists, before v1.6 | Count | Aegis | CRS PL1 | CRS PL2 |
| --- | --- | --- | --- | --- |
| All | 24,361 | **35.1%** | 87.8% | 91.5% |
| dotdotpwn.txt (encoded path traversal) | 21,130 | **27.9%** | 87.1% | 90.4% |
| Generic_ErrorBased.txt | 154 | 29.9% | 11.0% | 98.1% |
| command_exec.txt | 404 | 62.1% | 78.0% | 93.8% |

The hole was path traversal written the way old or lax decoders read it: overlong UTF-8 (`%c0%af` is `/`),
IIS `%u` escapes with slash look-alikes, double-nibble escapes (`%%32%%66`), broken escapes an old decoder
still turns into a slash, `?` and control bytes in place of dots. Ordinary URL decoding turns all of these
into noise, so the traversal signatures never saw a `../`. v1.6 reads such values into a separate "path
skeleton" that only the traversal signatures and the CRS file lists look at.

To keep a blind measure, every fresh list was split in two by a hash of the payload before the work. Misses
in the "studied" half were read; the "blind" half was only ever counted. Both are in the table above: the
blind half went from 35.5% to **97.9%**, and the 72,000 normal CSIC requests still raise **0** alarms. The
halves come from the same generators, so the blind half shows the fix generalises within them, not to attack
families nobody has written yet. Where CRS is still ahead on fresh lists: SQL probes without quotes
(`OR x=y`, `ORDER BY 10` with no comment) and bare commands without a separator (`netstat -an`, `dir C:\`),
which in a search field are also how people write.

**Two XSS lists left the held-out set.** Their misses were read for v1.6, so they are now in section 3.
XSS-With-Context-Jhaddix has 1,391 lines, of which 220 are payloads (`Exploit String:`); the rest are names,
authors, tags and descriptions, which no engine should block. On the 220 payload lines: Aegis **75.0%**, CRS
level 1 75.9%, level 2 91.4%. Most of the XSS-Vectors-Mario misses are HTML that cannot run (`<br/><hr/>`,
`</form>`, `<input type="submit">`), which Aegis lets through on purpose.

## Reading these numbers

- Single-token fuzz entries (`update`, `&`, `!`, `asc`) are in the lists but are not attacks on their own;
  blocking them would block real users. They count as misses here.
- A signature shield is the first layer. The point of Aegis is the second one: the hole in the code is
  patched, so a payload the shield misses still finds nothing to exploit.

## WordPress lab: a real CMS behind Aegis Edge (v1.3)

A real WordPress (github.com/WordPress/WordPress, SQLite, PHP 8.3) behind the gateway with the
`wordpress` preset, driven by Google Chrome through Playwright. Scripts: `benchmarks/wordpress/`;
numbers: `benchmarks/data/wordpress_lab.json`.

**Ordinary work, block mode.** Install, log in, quick draft, the block editor, a post with a Kaspi
button (`onclick`), a Yandex map iframe and an SQL sample, a page with a Yandex.Metrika counter,
autosaves, Cyrillic categories, settings with quotes, the comment blocklist, a user named O'Brien,
a profile bio with links, a photo upload, plugins, a navigation menu, export, visitor searches with
quotes and symbols, a comment with an emoji and a Kazakh name, an admin reply, the customizer:
**21 of 21 steps, 0 of 2,247 requests blocked.** With signatures alone (no preset) 3 of those
requests would have been blocked: the post, the Metrika page and the blocklist setting.

**Attacks, block mode** (each scenario from its own address):

| | |
| --- | --- |
| 40 password guesses on wp-login.php | 10 reach WordPress, 30 refused with 429; the same address still reads the site |
| xmlrpc `system.multicall` (200 passwords) and `pingback.ping` | 403, 403 |
| `?author=1`, REST `/wp/v2/users` (both URL forms) | 403 (allowed for signed-in editors) |
| `/wp-content/uploads/…/x.php`, `debug.log`, `wp-config.php.bak`, WPScan user-agent | 403 |
| Fake editor cookie + `<script>` post via REST | Aegis lets the markup through; WordPress refuses (401) |
| 400 page requests in a minute from one address | 429 after the limit (300 page requests; redirects count) |
| SecLists in search and comments: XSS / commands / LFI / SQLi | 110/110, 150/150, 126/150, 100/150 |

Most SQLi "misses" are list entries that are not attacks on their own (`update`, `like`, `asc`,
`0`); blocking those would block shoppers. Real misses found here (quote tautologies without a closing
quote, hex-encoded `waitfor delay`, `\x27UNION`, Windows paths) became signatures, and CSIC 2010
normal traffic stayed at 0 false alarms.

**Speed.** Median added latency +2.5 ms on a WordPress page (18.4 -> 20.9 ms) and +0.8 ms on a
static file; about 750 requests per second on 2 vCPU through Aegis with the PHP origin included,
0 errors at 32 concurrent clients.

**Not covered:** Bitrix and OpenCart presets are built from documentation and published attack
write-ups (including 1C-Bitrix's own advice on CVE-2022-27228), not from a running Bitrix.

## 1C-Bitrix lab: a real online shop behind Aegis Edge (v1.4)

1C-Bitrix: Управление сайтом 26.150.0, Enterprise for PostgreSQL (the trial distribution from
1c-bitrix.ru), with its "Интернет-магазин" solution and demo catalogue, installed by its own wizard in
Chrome (`benchmarks/bitrix/install.py`). PostgreSQL 16, PHP 8.3. Aegis in block mode with the `bitrix`
preset and the Bitrix connector (origin lock and editor pass). Scripts: `benchmarks/bitrix/`;
numbers: `benchmarks/data/bitrix_lab.json`.

**Ordinary work, block mode: 17 of 17 steps, 0 requests refused.** Shoppers: home, catalogue, smart
filter, searches with quotes and `<b>`, product with a size, cart, checkout with a Kazakh address and a
comment, registration. Staff: sign in, a product description with a table, an `onclick` Kaspi button and
a map iframe; a new page whose source has PHP and a Yandex.Metrika script; settings with quotes; a query
in the SQL console; the PHP command line; order and user filters; clearing the cache. Signatures alone
(no preset) would have blocked 3 of these requests: the description (twice) and the page source.

**Attacks, block mode:**

| | |
| --- | --- |
| 40 password guesses on the admin login | 10 reach Bitrix, 30 refused with 429; the address still reads the shop |
| CVE-2022-27228 (vote/uf.php), html_editor_action.php writes, `attachId[...][events]` | 403 |
| `/bitrix/tools/spread.php` backdoor, `.settings.php`, `dbconn.php~`, `/bitrix/backup/`, PHP in `/upload/`, `/.env` | 403 |
| Forged admin post (made-up `sessid`, `<script>` in the description) | 403 from Aegis |
| Request straight to the shop's server | 403 from the connector |
| 400 page requests in a minute from one address | 300 served, 100 refused with 429 |
| SecLists in search and the catalogue filter: XSS / commands / LFI / SQLi | 110/110, 150/150, 133/150, 106/150 |

**Speed.** Added latency through Aegis (median of 35, origin on the same machine): home page (287 KB)
120 -> 132 ms, catalogue 54 -> 57 ms, search 67 -> 78 ms, static JS +1 ms. Answers to requests with fields
are read before they are sent (they may have to be stopped); other pages stream and are read afterwards.

**Not covered:** these are scripted sessions on one machine, not production traffic. The editor pass
treats administrators and users with write access to the iblock or fileman modules as editors; other
Bitrix roles have not been tried.

**WordPress lab, re-run with v1.4 and the connector:** 21/21 steps, 0 requests refused; the forged
editor cookie posting `<script>` is now refused by Aegis (403) instead of by WordPress (401); a request
straight to WordPress gets 403; SecLists LFI 133/150, SQLi 106/150, XSS and commands 100%.


**Both labs, re-run with v1.5** (script-context XSS signals, static cache on): WordPress 21/21 steps and
1C-Bitrix 17/17 steps, 0 requests refused. PHP's built-in server, which serves both labs, sends no caching
headers for files, so nothing was cached here: the cache keeps only what the origin marks cacheable (nginx
and Apache send `Last-Modified` by default); its rules are covered by `tests/test_cache.py`. One new signal (PHP open tags as code injection) blocked a
Bitrix administrator saving a PHP page in the file manager during this run, so it was taken out again.
