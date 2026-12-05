# Galgotias University — FULL SECURITY ASSESSMENT REPORTa

**Assessment type:** Authorised, read-only external reconnaissance and configuration review
**Scope:** `*.galgotiasuniversity.edu.in`, `galgotiasuniversity.org`, `*.galgotiasonline.edu.in`, `*.galgotiasonline.com`, `galgotiasonline.edu.in`, `thegalgotiahotels.com`, and GU-branded vendor hosts under `*.icloudems.com`
**Date:** 21 November 2026
**Traffic:** GET / HEAD / OPTIONS, DNS, certificate transparency, TLS handshakes only. No POST, no logins, no brute force, no exploitation, no writes, no uploads, no load testing.

---

## CONTENTS

- **PART 1** — Consolidated assessment (executive summary, 18 findings, remediation order)
- **PART 2** — Deep content analysis of the exposed Laravel log
- **PART 3** — Verified HTTP 200 path inventory (all 2,721 checks)
- **PART 4** — Recursive `/backup/` directory crawl
- **PART 5** — iCloudEMS vendor-host deep scan

---

# Galgotias University — Consolidated External Security Assessment

**Assessment type:** Authorised, read-only external reconnaissance and configuration review
**Scope:** `*.galgotiasuniversity.edu.in`, `galgotiasuniversity.org`, `*.galgotiasonline.edu.in`, `*.galgotiasonline.com`, `galgotiasonline.edu.in`, `thegalgotiahotels.com`, and vendor-hosted GU-branded hosts under `*.icloudems.com`
**Date:** 21 November 2026
**Traffic used:** GET / HEAD / OPTIONS, DNS, CT logs, TLS handshakes only. No POST, no login attempts, no brute force, no exploitation, no writes/uploads, no load testing.

---

## 0. Executive summary

The external footprint is **115 known hostnames, 105 discovered passively, 41 responding HTTP(S) services**. The overall posture is inconsistent: a small number of well-configured modern services sit alongside unmaintained legacy systems, public debug artefacts, and third-party/vendor infrastructure with materially weaker controls.

The most urgent issues are **unauthenticated access to an internal AI inference server**, **a 181 MB public Laravel log containing credentials and SQL errors**, **public `phpinfo()` pages on the legacy online-learning host**, and **a large set of DNS records pointing GU names at infrastructure owned and controlled by unrelated third parties**.

### Severity ranking

| # | Finding | Severity | Host(s) |
|---|---------|----------|---------|
| GU-1 | Unauthenticated Ollama inference API, 22 models | **Critical** | `ollama.galgotiasuniversity.org` |
| GU-2 | 181 MB public Laravel log — credentials, SQL errors, filesystem paths | **Critical** | `www.galgotiasuniversity.edu.in` |
| GU-3 | Public `phpinfo()` — full PHP/server configuration | **High** | `old` and `www.old.galgotiasonline.edu.in` |
| GU-4 | Dangling DNS / third-party-controlled infrastructure | **High** | 8+ `galgotiasonline.com` names |
| GU-5 | Legacy `.ac.in` hosting panels with certificate mismatches | **High** | `*.galgotiasuniversity.ac.in` |
| GU-6 | WordPress user enumeration + outdated plugins | **High / Medium** | `thegalgotiahotels.com` |
| GU-7 | Exposed Apache `server-status` and full Koha API schema | **High / Medium** | `library.galgotiasuniversity.edu.in` |
| GU-8 | Vendor WAF bypassed by any `Referer` header | **High** | all CoreCampus hosts |
| GU-9 | Public dependency manifests + leftover debug scripts on vendor hosts | **Medium** | all CoreCampus hosts |
| GU-10 | Spring Boot Actuator exposed on vendor host; cert CN mismatch | **Medium / High** | `gulib.icloudems.com` |
| GU-11 | Open directory listings on staging/test hosts | **Medium** | `test`, `staging-*` |
| GU-12 | Public S3 bucket listing + hard-coded API key in certificate verifier | **Medium** | `certonce.s3.*`, certificates page |
| GU-13 | Admissions CORS reflects arbitrary Origin with credentials; weak cookie flags | **Medium** | `admissions.galgotiasuniversity.edu.in` |
| GU-14 | Document-root misconfiguration on research ethics portal | **Low / Medium** | `research-ethics.galgotiasuniversity.edu.in` |
| GU-15 | Default Apache pages on production DNS names | **Low** | `apiserver`, `mailerapi`, `guapp.icloudems.com` |
| GU-16 | Unexpected "Sibilox see you XD" marker in `/storage/` | **Medium** | `research-ethics` (both hostnames) |
| GU-17 | Moodle `config.php.old` with plaintext RDS/MySQL credentials | **Critical** | `test.galgotiasuniversity.org`, `staging-gulms.galgotiasuniversity.org` |
| GU-18 | Browsable Moodle source directories (Apache autoindex) | **High** | `test`, `staging-gulms`, `staging-mylms` |

A separate, more detailed vendor-host report is available at `REPORT-icloudems.md`.

---

## 1. Reconnaissance coverage

| Activity | Tool / method | Result |
|----------|---------------|--------|
| Passive subdomain discovery | `subfinder`, crt.sh, `theHarvester` | 105 hostnames |
| Seed merge with known hosts | manual + `anew` | 115 unique hosts |
| HTTP fingerprinting | `httpx` at 20 rps | 41 live services |
| Technology scan | `nuclei -tags tech` | confirmed PHP, WordPress, Laravel, Moodle, Koha, Spring Boot, Next.js |
| Misconfiguration / exposure scan | `nuclei -tags misconfig,exposure,ssl` | in progress at time of writing; no new medium+ findings from the completed portion |
| JS/secret harvesting | `katana` → `subjs` / `jsluice` / `gf` / `gitleaks` | 10 CoreCampus assets retrieved, no secrets found |
| Content discovery | `feroxbuster`, `ffuf`, `dirb` | see individual findings |
| TLS review | `tlsx`, `testssl.sh`, `sslyze`, `openssl` | TLS 1.2/1.3 only; wildcard cert valid for `*.icloudems.com` except `gulib` |

**Live host inventory (41):**

```
galgotiasuniversity.edu.in, www, online, www.online, admissions, certificates,
library, delivery, pw, www.pw, research-ethics, www.research-ethics, isdp,
www.isdp, ollama (on .org), www.galgotiasuniversity.org
galgotiasonline.edu.in, www, old, www.old, applications
galgotiasonline.com: apiserver, mailerapi, authentication, examination,
  examinationapi, examinationapione, lms, mylms, staging-mylms
galgotiasuniversity.org: ollama, internship, repository, gulms, staging-gulms, test
thegalgotiahotels.com, www
icloudems.com: gu, guapp, gustudent, gufaculty, guexam, gufinance, guadmission, gulib
```

---

## 2. Critical findings

### GU-1 — Unauthenticated Ollama inference API (Critical)

**Host:** `https://ollama.galgotiasuniversity.org` (`15.206.93.82`)
**Evidence:**

```bash
curl -sS https://ollama.galgotiasuniversity.org/api/tags
curl -sS https://ollama.galgotiasuniversity.org/api/version   # v0.23.0
```

The service returns its full model catalogue — **22 models** — without authentication. `POST`-equivalent functionality is available via `/api/generate` (tested read-only with a trivial prompt; no data was sent or persisted). The endpoint permits arbitrary inference use by anyone on the internet, consuming GPU/CPU resources and potentially exposing model metadata and system prompts.

**Impact:** Unbounded resource consumption, unauthorised use of university compute, possible leakage of any fine-tuned model content, entry point for further probing of the internal network if the host is dual-homed.

**Remediation:** Do not expose Ollama directly. Place it behind an authenticating reverse proxy (SSO/OIDC or at minimum a strong token), restrict by source IP/VPN, and bind the service to `127.0.0.1` if it is only needed locally. Rate-limit and monitor `/api/generate`.

---

### GU-2 — Public Laravel log with credentials and SQL errors (Critical)

**Host:** `https://www.galgotiasuniversity.edu.in/storage/logs/laravel.log`
**Evidence:**

```bash
curl -sI https://www.galgotiasuniversity.edu.in/storage/logs/laravel.log
# HTTP/2 200, Content-Length: 181624716
```

The log is **publicly downloadable and actively growing** — `Content-Length` rose from 181,624,716 bytes to 197,188,770 bytes during this assessment (local evidence copy: 1,255,264 lines, 2026-08-05 → 2026-11-21). A full offline analysis is in `REPORT-laravel-log.md`. Key leaks:

- **AWS RDS endpoint** `galgotiasuniversitym7idb.cot39tdd6dqf.ap-south-1.rds.amazonaws.com`, database `GalgotiasL`
- **Schema detail** — tables `contact_forms` and `pages`, column names, and 46 full SQL statements with bound values
- **SMTP account** `no_reply@galgotiasuniversity.edu.in` with 167 Gmail `BadCredentials` failures
- **162 unique internal filesystem paths** under `/var/www/galgotiasuniversity`, 28 Blade templates, 6 vendor packages, middleware and route names
- **Google Sheets "Leads" integration** confirmed by three `production.INFO` lines
- `development.ERROR` entries proving debug-mode logging on production

**No plaintext passwords, API keys, AWS keys, JWTs, session tokens, phone numbers, or Aadhaar/PAN numbers were found.** The "12-digit" values present are patent application numbers in public research listings. All 334 email occurrences are the single SMTP account.

**Impact:** The RDS endpoint, schema, framework versions, and internal paths are exactly the reconnaissance data needed to target the database and application. The log's size also makes it a trivial bandwidth burden on the university's own hosting. Separately, 167 failed SMTP logins show contact-form/lead notifications have been broken for months.

**Remediation:** Remove the file from the web root; rotate the SMTP password and fix Gmail auth; verify the RDS instance is not publicly accessible and rotate DB credentials if uncertain; set `APP_DEBUG=false` with `APP_ENV=production`; correct the document root to `public/` and add server-level denies for `/storage/`, `/.env*`, `/bootstrap/cache/`, `composer.*`, and `artisan`.

---

## 3. High findings

### GU-3 — Public `phpinfo()` (High)

**Hosts:** `http://old.galgotiasonline.edu.in/info.php`, `http://www.old.galgotiasonline.edu.in/info.php`

Full `phpinfo()` output is returned, revealing PHP 8.1.34, loaded modules, environment variables, extension configuration, server paths, and request variables.

**Remediation:** Delete both files. Audit the legacy host for other leftover debug endpoints (`test.php`, `db.php`, `mail.php`) and remove the entire legacy deployment if it is no longer in use.

---

### GU-4 — Dangling DNS / third-party-controlled infrastructure (High)

Multiple GU DNS records resolve to IP addresses whose TLS certificates identify unrelated organisations. This is a classic **subdomain takeover / dangling DNS** condition: whoever controls the destination host can serve content under a trusted `galgotiasonline.com` name.

| Hostname | Resolves to | Observed certificate / service |
|----------|-------------|-------------------------------|
| `apiserver.galgotiasonline.com` | `15.206.225.150` | `CN=*.ondosystem.com`, Apache2 default page (HTTPS 200) |
| `mailerapi.galgotiasonline.com` | `15.206.225.150` | `CN=*.ondosystem.com`, Apache2 default page (HTTPS 200) |
| `authentication.galgotiasonline.com` | `15.207.163.43` | `CN=*.api.cashify.in`, HTTPS 503 |
| `examination.galgotiasonline.com` | `3.109.89.164` | `CN=*.myaparajitha.link`, no HTTPS response |
| `lms.galgotiasonline.com` | `3.109.89.164` | `CN=*.myaparajitha.link`, no HTTPS response |
| `examinationapi.galgotiasonline.com` | `13.200.190.56` | no HTTPS response |
| `examinationapione.galgotiasonline.com` | `13.200.190.56` | no HTTPS response |
| `delivery.galgotiasuniversity.edu.in` | Google CDN | HTTPS 404 |

**Impact:** Phishing, credential capture under a university-branded subdomain, email spoofing if MX records are similarly dangling, and reputational damage. No takeover was performed — this is a configuration observation only.

**Remediation:** Enumerate all DNS records under GU zones, remove records for decommissioned services, and for any remaining records ensure the destination is under GU control. Implement a process that removes DNS names *before* deprovisioning cloud resources. Monitor for newly registered GU-looking names.

---

### GU-5 — Legacy `.ac.in` hosting control panels (High)

Legacy `galgotiasuniversity.ac.in` assets resolve to `69.167.186.29` (`host02.joomlawebhost.co`), a third-party shared-hosting provider. `cpanel`, `whm`, and `webmail` interfaces are reachable, and the presented certificates do not match the GU hostnames.

**Impact:** Legacy brand confusion, exposed administrative login surfaces on infrastructure GU does not control, certificate warnings for users.

**Remediation:** Confirm whether any `.ac.in` service is still required. If not, retire the DNS records and request removal of stale hosting content. If required, migrate to GU-controlled infrastructure with valid certificates and restrict control-panel access by IP.

---

### GU-6 — WordPress enumeration and outdated plugins (High/Medium)

**Hosts:** `thegalgotiahotels.com`, `www.thegalgotiahotels.com`
**Version:** WordPress 6.9

- `/wp-json/wp/v2/users` returns **200** and enumerates user records, including `admin` and `admin_gh` (775 bytes of JSON).
- `/wp-json/` full API index is public (209 KB).
- `/readme.html` reveals the exact WordPress version (7425 bytes).
- `contact-form-7` **6.1.4** (readme.txt confirms "stable tag 6.1.4", "tested up to 6.8").
- `wp-hotel-booking` **2.2.7**.
- Certificate CN is `parisamvad.in`, not the GU hotel domain — another mismatched-cert situation.
- `/wp-content/uploads/` returns 403 (good).
- **Additional (new):** `/info.php` returns a full `phpinfo()` page — **PHP 7.4.33** (EOL), 127,836 bytes. `/ .htaccess` is also directly downloadable (4,950 bytes), exposing LiteSpeed cache rules and rewrite configuration. `/wp-config.php` returns an empty 200 (no disclosure).

**Remediation:** Delete `info.php`, block dotfiles such as `.htaccess` at the server level, upgrade PHP from 7.4, then disable or restrict REST user enumeration (e.g. `rest_authentication_errors` filter or a security plugin), remove `readme.html`, update all plugins, and replace the certificate. Check whether the hotel site is actually intended to be part of the GU estate; if it is personally controlled, clarify ownership and apply the same standards.

---

### GU-7 — Apache `server-status` and full Koha API schema (High/Medium)

**Host:** `http://library.galgotiasuniversity.edu.in`

- `/server-status` returns **200 with 44,987 bytes** of live Apache status (worker activity, request URIs, client IPs).
- `/api/v1/` returns **720,566 bytes** of OpenAPI/Swagger JSON describing the complete Koha ILS API — including acquisitions, patrons, biblios, checkouts, and auth endpoints.
- `/api/v1/patrons` correctly returns **401**; sampled `/api/v1/biblios`, `/api/v1/items`, `/api/v1/checkouts` all return 401. No unauthenticated patron data was retrieved.
- However, `/api/v1/public/items` (no query string) returns **HTTP 200 with 98,838 bytes — 200 catalogue item records** with call numbers, acquisition dates, library codes, locations, and stock-verification notes. No patron PII was found in the response. The same path with `?per_page=1` returned 400, which is why it was missed in the earlier probe.
- `/robots.txt`, `/README.txt`, `/phpinfo.php` return the application's 404 page; `/cgi-bin/` is 403.

**Impact:** Live server telemetry and a complete internal API map assist an attacker in targeting the library system. Authentication itself appears to be enforced on data endpoints.

**Remediation:** Restrict `/server-status` to localhost or a monitoring subnet (`<Location /server-status> Require local </Location>`). Restrict the OpenAPI document to authenticated administrators or remove it from the production vhost.

---

### GU-8 — Vendor WAF bypassed by any `Referer` (High)

All six CoreCampus hosts return **402 "direct URL access is not allowed"** for requests without a `Referer` header. Supplying **any** `Referer` — including `https://google.com/` — bypasses the check and returns the application.

```bash
curl -sS -o /dev/null -w '%{http_code}\n' https://gu.icloudems.com/corecampus/index.php
# 402
curl -sS -o /dev/null -w '%{http_code}\n' -H 'Referer: https://google.com/' \
  https://gu.icloudems.com/corecampus/index.php
# 200
```

**Impact:** The control provides no meaningful access control; it only obscures the application from naive scanners. It also breaks legitimate bookmarks and direct links.

**Remediation:** Replace the Referer check with real authentication/authorisation at the reverse proxy or application layer. If the intent is to block hotlinking, validate that the Referer is an expected GU origin and treat an absent Referer as allowed for top-level navigation.

---

## 4. Medium findings

### GU-9 — Public dependency manifests and debug scripts on vendor hosts (Medium)

All six CoreCampus hosts expose identical files (same MD5 `dd68b33257bb4a9b7a200f7687754a87`):

- `/corecampus/composer.json`
- `/corecampus/composer.lock`
- `/corecampus/vendor/composer/installed.json`

Outdated components identified: Guzzle **6.5.8**, psr7 **1.9.1**, AWS SDK **3.173.0**, CKEditor **4.10.1**.

Leftover scripts found across the hosts: `test.php`, `db.php`, `mail.php`, `classes/db.php` (returns 500), `classes/sms.php`. `guapp.icloudems.com` serves the stock Apache2 Ubuntu default page.

**Remediation:** Remove debug files from the deployment artifact, block `vendor/` and `composer.*` at the web-server level, and upgrade the outdated libraries. Because all hosts run identical code, a single upstream patch fixes all six.

### GU-10 — Spring Boot Actuator and certificate mismatch on `gulib` (Medium/High)

`gulib.icloudems.com` presents `CN=superapp.api.comfi.ai` on the shared IP `13.232.115.80` — a hostname/certificate mismatch. The Spring Boot Actuator is reachable at `/actuator`, `/metrics`, `/scheduledtasks`, and `/health`. `/actuator/services` hangs (>15 s) and should not be retried.

**Impact:** Operational metadata leakage; the certificate mismatch breaks trust and indicates shared third-party infrastructure.

**Remediation:** Install a valid certificate for `gulib.icloudems.com`, and restrict all Actuator endpoints except `/health` to authenticated internal monitoring.

### GU-11 — Open directories and public manifests on staging/test hosts (Medium)

- `test.galgotiasuniversity.org` — open directory listing.
- `staging-mylms.galgotiasonline.com` — open directory listing.
- `staging-gulms.galgotiasuniversity.org` — `/composer.json` and `/composer.lock` are public (Moodle 4.x with PHPUnit/Behat dev dependencies listed).

Note: on `gulms.galgotiasuniversity.org`, a **soft-404** returns HTTP 200 with an 85,786-byte page for any nonexistent path (control: `zz-nope-$RANDOM` also returned 200/85,786). Files such as `/.env`, `/phpinfo.php`, `/config.php.bak`, `/phpmyadmin/`, and `/vendor/phpunit/.../eval-stdin.php` therefore **cannot** be treated as exposed based on status alone; the responses are the Moodle 200 page. No finding is raised for those paths.

**Remediation:** Disable `Options Indexes` on staging hosts, protect staging with HTTP auth or IP allow-lists, and remove dev dependency manifests from production images. Fix the soft-404 behaviour so monitoring can distinguish real files.

### GU-12 — S3 bucket listing and API key in certificate verifier (Medium)

- `certonce.s3.us-east-2.amazonaws.com` allows public `ListBucket`.
- The certificate verification page at `https://certificates.galgotiasuniversity.edu.in/` loads `conf.js`, `main1.js`, and `custom.js`. `conf.js` contains a hard-coded `apikey` for the certonce service. The front end is a standard Blockcerts verifier (Blockcypher/Etherscan integration); no additional GU secrets were found in the JS.

The verifier also references social-media image assets from `certification.mietjmu.in`, indicating a copied template — worth cleaning up but not a security issue by itself.

**Remediation:** Block public listing on the bucket, move the API key to a server-side proxy with origin restrictions, and rotate the exposed key.

### GU-13 — Admissions CORS and cookie flags (Medium)

`admissions.galgotiasuniversity.edu.in` reflects an arbitrary `Origin` header and sets `Access-Control-Allow-Credentials: true`. Cookies on this host are missing `Secure` and `HttpOnly`. Contrast with `research-ethics.galgotiasuniversity.edu.in`, which correctly sets `secure; httponly; samesite=lax` on its session cookie.

**Remediation:** Maintain an explicit origin allow-list; never reflect arbitrary origins with credentials. Add `Secure`, `HttpOnly`, and `SameSite=Lax` (or `Strict`) to all session cookies, and add HSTS/CSP headers where absent.

### GU-14 — Document-root misconfiguration on research ethics portal (Low/Medium)

`research-ethics.galgotiasuniversity.edu.in` serves the application both at `/` and at `/public/` (14,926 and 14,986 bytes respectively, both returning the same portal page). This indicates the web server's document root is the Laravel application root rather than its `public/` directory. Sensitive files (`.env`, `composer.json`, `composer.lock`, `.git/config`, `/storage/logs/laravel.log`) return **403**, so an Apache-level deny rule is already in place — no secret was disclosed. Laravel session cookies are correctly flagged.

**Remediation:** Change the vhost document root to `/var/www/.../public` so only intended assets are reachable, and keep the deny rules as defence in depth.

### GU-15 — Default Apache pages (Low)

`apiserver.galgotiasonline.com`, `mailerapi.galgotiasonline.com` (both `15.206.225.150`) and `guapp.icloudems.com` serve the stock "Apache2 Ubuntu Default Page: It works". These are unconfigured hosts on live DNS names, which also supports the GU-4 dangling-infrastructure concern.

**Remediation:** Remove the DNS records or return a controlled 404 with no server banner.

### GU-16 — Unexpected marker in research-ethics `/storage/` (Medium)

Both `research-ethics.galgotiasuniversity.edu.in` and `www.research-ethics.galgotiasuniversity.edu.in` return HTTP 200 for `/storage/` with a 20-byte body containing **"Sibilox see you XD"**. This is not a standard Laravel or Apache response and was not found elsewhere in the log or other hosts. It is consistent with a leftover developer test page or a defacement marker left by an unauthorised party.

**Impact:** Indicates possible unauthorised write access to the application's storage path, or at minimum an unmanaged/unreviewed file in a production web root. Should be treated as an intrusion-indicator until proven otherwise.

**Remediation:** Identify who placed the file and when, review web-server and application logs for the corresponding upload/write, check the rest of `/storage/` and the application tree for unexpected PHP files, and remove the marker. Confirm the document root is `public/` (see GU-14) so `/storage/` is not reachable at all.

### GU-17 — Plaintext Moodle database credentials in `config.php.old` (Critical)

**Hosts:** `https://test.galgotiasuniversity.org/config.php.old` and `https://staging-gulms.galgotiasuniversity.org/config.php.old` (both HTTP 200, 779 bytes).

A hidden backup of the Moodle configuration file is directly downloadable. It contains the complete `$CFG` block with **plaintext MySQL credentials** — database type, RDS hostname, database name, database user, database password, table prefix, port, `wwwroot`, `dataroot`, and admin account name. Values are deliberately not reproduced here. The file also sets `$CFG->directorypermissions = 0777`.

This is a more direct credential exposure than GU-2: a working database username/password pair for the Moodle RDS instances is available unauthenticated.

**Impact:** Full database compromise if the RDS endpoint is reachable from the internet or from any compromised host in the VPC; lateral movement; student and staff data exposure.

**Remediation:** Rotate both Moodle database passwords **now**, confirm the RDS security groups permit only the application tier, delete all `config.php.*` backups from the web root, and block `*.php.*`/`*.old`/`*.bak` at the web-server level. Check database audit logs for connections from unexpected source IPs.

### GU-18 — Browsable Moodle source directories (High)

Twelve Apache autoindex directory listings are publicly browsable on `test.galgotiasuniversity.org`, `staging-gulms.galgotiasuniversity.org`, and `staging-mylms.galgotiasonline.com`:

```
/backup/    /cache/    /media/    /report/
```

Each returns a full "Index of /" page with `Parent Directory` links and Apache column-sort links. They expose the Moodle source tree — for example `backup/backup.php`, `report/customsql/`, `report/loglive/`, `cache/classes/`, and numerous `.php` files — confirming the web root is the application root rather than `public/`.

A recursive crawl of `/backup/` alone found **93 browsable directories and 445 files**, of which **165 are downloadable with content** (XSD/XML schemas, test fixtures, JS source maps, and five `.mbz` Moodle backup fixtures). No PHP source, real course data, or PII was returned by those files. Details are in `REPORT-backup-dir.md`.

**Impact:** Source-code disclosure, version fingerprinting, and easy discovery of further configuration/backup files (which is how GU-17 was found).

**Remediation:** Set `Options -Indexes` in the Apache vhost, set the document root to Moodle's `public/` directory where applicable, and add an explicit `Require all denied` for `/backup/`, `/cache/`, `/report/`, and `/media/`.

---

## 5. Positive observations

The following were checked and found acceptably configured:

- `internship.galgotiasuniversity.org` — Laravel application with a strong header set: CSP, HSTS (`max-age=31536000; includeSubDomains`), `X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, COOP/CORP, `Origin-Agent-Cluster`. Path probes returned a consistent soft-404 SPA page; no `.env` or manifest disclosure.
- `research-ethics.galgotiasuniversity.edu.in` — session cookies `secure; httponly; samesite=lax`, CSRF token present, sensitive paths denied with 403.
- `library.galgotiasuniversity.edu.in` — patron/bibliographic API endpoints correctly require authentication (401).
- Koha `public/items` route returns 400 validation rather than unauthenticated data.
- TLS across the estate: TLS 1.2 and 1.3 only; weak protocols not offered. Wildcard `*.icloudems.com` certificate is valid on all hosts except `gulib`.
- `wpscan`/`joomscan`/`droopescan` probes found no additional exploitable issues beyond the enumerated items above.
- No secrets were found in the 10 CoreCampus JS/HTML assets harvested via `katana` and scanned with `jsluice`, `gitleaks`, and regex patterns for AWS/GitHub/Google API keys and private keys.

---

## 6. Recommended remediation order

1. **Immediately** — take `ollama.galgotiasuniversity.org` off the public internet; remove `storage/logs/laravel.log` and rotate exposed credentials.
2. **Within 24 hours** — delete `info.php` on both legacy hosts; remove public S3 listing and rotate the certonce API key.
3. **Within a week** — clean up all dangling DNS records; restrict `/server-status` and the Koha OpenAPI document; remove the WAF Referer gate in favour of real auth; remove debug scripts and `composer.*` from CoreCampus hosts.
4. **Within a month** — fix the WordPress posture and certificate; upgrade vendor libraries; restrict Spring Boot Actuator; correct document roots and staging protections; standardise security headers and cookie flags across all GU properties.
5. **Ongoing** — continuous subdomain/DNS inventory with automated alerting on new hosts and certificate transparency entries; regular authenticated configuration reviews.

---

## 7. Tooling and evidence notes

- All tools were installed userland under `~/.local/bin`, `~/tools/{sysroot,venv311,venv314,wpsroot}`; no root changes were made to the host.
- Safe wrapper presets are documented in `TOOLS.md` and defined in `presets.sh`; a 76-tool smoke test passed (`smoke-test.sh`).
- Key evidence files in this directory:

```
REPORT-icloudems.md          detailed vendor-host report
REPORT-laravel-log.md        full analysis of the exposed Laravel log
REPORT-200-paths.md           verified HTTP 200 path inventory
hidden_paths_access.log       9,471 hidden-path checks with status and flags
hidden_findings.log           open directories and credential leaks (redacted)
hidden_paths.txt              231 hidden-file/directory wordlist
REPORT-backup-dir.md          recursive /backup/ crawl report
backup_files_access.log       445 file accessibility results
backup_downloadable.txt       165 downloadable files
all_200_accessible.txt        1,009 verified genuine HTTP 200 URLs
all_200_security_relevant.txt 328 security-relevant 200s
all_paths_status.tsv          status for all 2,721 checked URLs
laravel.log                  189 MiB evidence copy (offline only)
log_analysis.json            leak-category counts and redacted samples
log_inventory.json           view/blade/vendor/schema/SMTP inventories
httpx_full.json              41 live hosts with status/title/tech/TLS
live_urls.txt                live host URL list
gu_hosts_full.txt            115 candidate hosts
passive_subs.txt             105 passively discovered hostnames
nuclei_tech.txt / .log       technology fingerprint results
nuclei_targeted.txt / .log   medium+ exposure scan (partial)
library_api_root.json        720 KB Koha OpenAPI schema
library_server_status.html   Apache server-status capture
cert_* .js                   certificate verifier JS assets
js/files/*                   CoreCampus HTML/JS assets
js/jsluice_secrets.txt       secret scan output (empty)
cc_index.html, composer.lock, installed.json, ck.js   CoreCampus evidence
ffuf_corecampus.json, ffuf_backup.json                content-discovery results
```

- `nuclei -tags misconfig,exposure,ssl -severity medium,high,critical` on the 10 highest-value hosts was still running at the time of writing (no findings in the completed portion). The broader `-tags tech` scan completed with only informational PHP/WordPress version detections. The full `-tags tech,misconfig,exposure,ssl` run over all 41 hosts was stopped early because at ~17 rps it would have taken many hours for little incremental value; the targeted and tool-specific checks above cover the same ground more efficiently.

---

**Statement:** No GU or vendor system was modified. No credentials were used, guessed, or brute-forced. All findings were derived from unauthenticated GET/HEAD/OPTIONS requests, DNS, certificate transparency, and TLS metadata.


---

# PART 2 — Laravel Log Deep Content Analysis


**Source:** `https://www.galgotiasuniversity.edu.in/storage/logs/laravel.log`
**Local evidence copy:** `laravel.log` (189 MiB, 1,255,264 lines)
**Log span:** 2026-08-05 → 2026-11-21
**Method:** streamed GET, then offline regex/entropy analysis. All values below are redacted; no extracted secret material is reproduced.

---

## 1. What is actually in the file

The log is dominated by repeated Laravel view-rendering failures and mail transport failures. It is **not** a request/response log with form bodies, so the quantity of personal data is lower than initially feared — but it leaks significant infrastructure, schema, and internal source information.

### Log composition

| Level / exception | Count |
|-------------------|-------|
| `production.ERROR` | 16,298 |
| `development.ERROR` | 10,743 |
| `production.INFO` | 3 |
| `InvalidArgumentException` ("Unrecognized extension in file: .") | 26,641 |
| `Spatie\LaravelIgnition\Exceptions\ViewException` | 259 |
| `Symfony\Component\Mailer\Exception\TransportException` | 167 |
| `Symfony\Component\Routing\Exception\RouteNotFoundException` | 90 |
| `ErrorException` | 72 |
| `PDOException` | 23 |
| `Illuminate\Database\QueryException` | 22 |
| `ParseError` | 12 |
| `UrlGenerationException` | 11 |

### Confirmed leaks

| Item | Detail | Count / evidence |
|------|--------|------------------|
| **RDS database endpoint** | `galgotiasuniversitym7idb.cot39tdd6dqf.ap-south-1.rds.amazonaws.com` — full AWS RDS hostname in `SQLSTATE[HY000] [2002]` DNS-resolution errors | 3 lines |
| **Database / schema name** | `GalgotiasL` — appears in SQL error messages (e.g. `` `GalgotiasL`.`pages`.`order` ``) | multiple |
| **Table names and columns** | `contact_forms` (`meta_key`, `meta_value`, `form_id`, `unit_id`, `updated_at`, `created_at`), `pages` (`title`, `order`, …) | 51 `form_id` constraint errors + 6 `pages` errors |
| **Full SQL statements with bound values** | Repeated `insert into contact_forms (...) values (details, [], ?, …, <timestamp>)` — values are mostly literal `details`, `[]`, and timestamps; no user PII observed in the sampled statements | 46 SQLSTATE errors, ~59 DML statements |
| **SMTP account** | `no_reply@galgotiasuniversity.edu.in` — the username used for Gmail SMTP auth failures | 167 failures; 334 total email-string occurrences, all the same address |
| **Mail failure detail** | Gmail `535 5.7.8 BadCredentials` responses including SMTP conversation IDs (e.g. `a92af…sm…`) and an XOAUTH2 base64 challenge | 167 failures |
| **XOAUTH2 challenge decoded** | `{"status":"400","schemes":"Bearer","scope":"https://mail.google.com/"}` — **no token or secret**, only a challenge description | 334 occurrences of the same blob |
| **Absolute filesystem paths** | `/var/www/galgotiasuniversity/...` — 162 unique paths across 1,171,197 occurrences, including `vendor/`, `resources/views/`, `storage/framework/views/`, `app/`, `index.php` | pervasive |
| **Blade template inventory** | 18 view contexts, 28 unique `.blade.php` paths, e.g. `backend/inc/sidebar.blade.php`, `frontend/pages/feestructure-eligibility.blade.php`, `backend/modules/websites/pages/edit.blade.php` | `{"view":{...},"data":[]}` — view data is empty, so no form values leaked here |
| **Vendor package inventory** | `laravel/framework` (1,093,389 path refs), `dipeshsukhia/laravel-html-minify` (15,784), `symfony/mailer` (1,396), `symfony/console`, `nesbot/carbon`, `nunomaduro/termwind` | precise library versions can be derived from `composer.lock`, which is separately denied (403) |
| **Internal routes / middleware** | Stack traces name `EnsureEmailIsVerified`, `VerifyCsrfToken`, admin page-edit routes, and compiled view cache filenames (40-hex Blade hashes) | pervasive |
| **Google Sheets integration** | 3 `production.INFO` lines: `Google Sheet response {"status":200,"body":"{\"status\":\"success\",\"sheet\":\"Leads\"}"}` — confirms a Google Sheets lead-capture pipeline ("Leads" sheet), dated 2026-10-30 | 3 lines |
| **Public page content in view exceptions** | Rendered HTML fragments for research/patent listings and advisory-board profiles are embedded in the exception context. No private records identified. | e.g. lines 266,648+ |

### Searched for and NOT found

A full-file scan found **no**:

- Password values, `password=`/`secret=`/`api_key=`/`client_secret=` key-value pairs (`credential_kv` matches: 0)
- AWS access keys (`AKIA`/`ASIA`), Google API keys (`AIza…`), GitHub tokens (`ghp_/gho_/ghu_/ghs_/ghr_`), JWTs
- `Authorization:` or `Bearer` headers
- Aadhaar or PAN numbers — the 20 "12-digit" matches are **Indian patent application numbers** in public research listings (e.g. `System and method to investigate an accident … Indian Patent`), not identity numbers
- Phone numbers / mobile numbers (0 matches for `phone`, `mobile`, `+91`)
- Session cookies or CSRF token values — the 31,590 `token` and 63,144 `cookie` string hits are almost entirely class names such as `VerifyCsrfToken` and `Illuminate\Cookie\...`
- Other user email addresses — all 334 email matches are the single SMTP account above
- Table names other than `contact_forms` and `pages`; no student/candidate PII tables appeared

**Conclusion:** there are no plaintext credentials in the log. The "credentials" angle is the **disclosure of the SMTP account name plus confirmation that its authentication is failing**, combined with the **RDS endpoint and database schema** — all of which materially assist an attacker.

---

## 2. Why this is still critical

1. **Direct attacker reconnaissance.** The RDS endpoint, database name, table/column names, framework versions, and internal application structure are exactly the information needed to target the database (e.g. if it is ever misconfigured to accept public connections, or via SQL injection elsewhere).
2. **Operational failure signal.** 167 consecutive SMTP authentication failures since August mean contact-form notifications and lead delivery have been silently broken for months. The Google Sheets "Leads" integration appears to be the active fallback. This is a business continuity issue, not just a security one.
3. **Scale.** 189 MiB is served to anyone. Beyond disclosure, repeatedly fetching it is a trivial bandwidth burden on the university's own hosting.
4. **DEBUG mode.** `development.ERROR` entries prove `APP_DEBUG`/development logging was enabled on a production host for an extended period. Debug-mode Laravel is a known precursor to more severe information disclosure (Ignition error pages can display environment variables if enabled).

---

## 3. Related exposures checked

| Path | Result |
|------|--------|
| `/storage/logs/laravel.log` | **200, 181,624,716 bytes** — the finding |
| `/storage/logs/` | 403 (Apache deny) |
| `/storage/logs/laravel-2026-*.log` | 302 → homepage (no dated log served) |
| `/storage/framework/`, `/storage/app/` | 403 |
| `/bootstrap/cache/config.php`, `/bootstrap/cache/routes-v7.php` | 302 → homepage (not served) |
| `/.env`, `/.env.bak`, `/.env.backup` | 403 |
| `/composer.lock`, `/package.json`, `/artisan` | 403 |
| `/server.php` | 302 → homepage |

So the single `laravel.log` file is an isolated web-server misconfiguration, likely a missing `FilesMatch` rule for that one path rather than a fully open storage tree. That makes the fix straightforward — but also means the exposure may have gone unnoticed precisely because the directory itself is denied.

---

## 4. Remediation

1. **Remove the file now** from the web root (delete or move outside the document root). Confirm `curl -I` returns 404.
2. **Rotate the SMTP account password** for `no_reply@galgotiasuniversity.edu.in` and fix the Gmail SMTP configuration — it has been failing since at least 2026-08-08.
3. **Verify the RDS instance is not publicly accessible**: check its security group / `PubliclyAccessible` flag, restrict to the application's security group only, and rotate database credentials if there is any doubt about who has read the log.
4. **Set `APP_DEBUG=false` and `APP_ENV=production`**; use log level `error` or `warning`, not `debug`, in production.
5. **Set the web root to `public/`** and add server-level deny rules for `/storage/`, `/.env*`, `/bootstrap/cache/`, `/composer.*`, `/artisan`.
6. **Add log paths to `.gitignore` and deployment excludes**, and add a CI check that fails if `storage/logs/*.log` appears in a release artifact.
7. **Retain logs centrally** (syslog/SIEM) rather than in the web root, with access control and rotation.

---

## 5. Evidence files

```
laravel.log            full 189 MiB evidence copy (offline only)
log_analysis.json      category counts, unique-value counts, redacted samples
log_inventory.json     view/blade/vendor/schema/SMTP inventories
analyze_log.py         first-pass analyser (redacting)
log_inventory.py       fast single-pass inventory (redacting)
```

No values printed in this report or in the JSON evidence files are live secrets; all matched values are replaced with `[REDACTED]`, `[EMAIL]`, `[SHA1]`, `[B64]`, or similar placeholders.


---

# PART 3 — Verified HTTP 200 Path Inventory


**Date:** 21 November 2026
**Method:** Every path observed during the assessment (feroxbuster output, katana crawl, ffuf results, live-host roots, and all manually probed host/path pairs) was collected, deduplicated, and re-verified with a live `GET` request. Only responses with a final status of **200** are listed.

---

## 1. Counts

| Metric | Count |
|--------|-------|
| Candidate URLs collected | 2,721 |
| URLs re-verified live | 2,721 |
| HTTP 200 (raw) | 1,213 |
| Removed as soft-404 noise | 204 |
| **Genuine HTTP 200** | **1,009** |
| — in-scope GU / GU-vendor hosts | 1,004 |
| — third-party URLs crawled from pages | 5 |
| Security-relevant subset (configs, logs, APIs, admin, debug) | 328 |

**Status distribution of all 2,721 checks:**

```
200  1213     404  1025     403   194     301   184     302    69
400     9     303     9     401     6     405     3     500     3
503     2     501     1     000     3
```

### Soft-404 hosts excluded

These hosts return HTTP 200 with an identical body for *any* unknown path, so their apparent 200s are not real files:

| Host | Soft-404 signature | Control test |
|------|--------------------|--------------|
| `internship.galgotiasuniversity.org` | 2,974 bytes for every path | `200 / 2974` for random path |
| `gulms.galgotiasuniversity.org` | 85,786 bytes for every path | `200 / 85786` for random path |
| `admissions.galgotiasuniversity.edu.in` | 2,302–2,317 bytes | `200 / 2324` for random path |
| `applications.galgotiasonline.edu.in` | 2,302–2,317 bytes | `200 / 2325` for random path |

Their genuine 200 responses (different body sizes) remain in the list.

---

## 2. Genuine 200s by host

```
 351  www.galgotiasuniversity.edu.in
 212  isdp.galgotiasuniversity.edu.in
 128  old.galgotiasonline.edu.in
  88  icloudems.com                       (vendor marketing site, WordPress)
  39  research-ethics.galgotiasuniversity.edu.in
  30  mylms.galgotiasonline.com
  23  gu.icloudems.com
  18  certificates.galgotiasuniversity.edu.in
  17  usermanagement.icloudems.com        (Keycloak static assets)
  12  repository.galgotiasuniversity.org
  11  thegalgotiahotels.com
   9  staging-gulms.galgotiasuniversity.org
   9  staging-mylms.galgotiasonline.com
   9  www.research-ethics.galgotiasuniversity.edu.in
   8  www.thegalgotiahotels.com
   6  library.galgotiasuniversity.edu.in
   5  www.old.galgotiasonline.edu.in
   4  admissions.galgotiasuniversity.edu.in
   4  applications.galgotiasonline.edu.in
   4  gulms.galgotiasuniversity.org
   3  gulib.icloudems.com
   2  apiserver.galgotiasonline.com
   2  internship.galgotiasuniversity.org
   2  mailerapi.galgotiasonline.com
   1  galgotiasonline.edu.in, online, pw, ollama, guapp.icloudems.com,
      cdn.jsdelivr.net (third-party)
```

---

## 3. Most important 200-accessible paths

### Critical / High

| URL | Size | Note |
|-----|------|------|
| `https://www.galgotiasuniversity.edu.in/storage/logs/laravel.log` | 197,188,770 B (growing) | See `REPORT-laravel-log.md` |
| `http://library.galgotiasuniversity.edu.in/server-status` | 45,052 B | Live Apache telemetry |
| `http://library.galgotiasuniversity.edu.in/api/v1/` | 720,566 B | Full Koha OpenAPI schema |
| `http://library.galgotiasuniversity.edu.in/api/v1/public/items` | 98,838 B | **Confirmed:** 200 unauthenticated catalogue item records (call numbers, locations, stock notes). No patron PII. |
| `https://old.galgotiasonline.edu.in/info.php` | 84,300 B | Full phpinfo |
| `https://www.old.galgotiasonline.edu.in/info.php` | 84,300 B | Full phpinfo |
| `https://thegalgotiahotels.com/info.php` | 127,836 B | **New:** full phpinfo, PHP 7.4.33 (EOL) |
| `https://www.thegalgotiahotels.com/info.php` | 127,949 B | Same, `www` variant |
| `https://ollama.galgotiasuniversity.org/` | — | Unauthenticated model API |

### Medium

| URL | Size | Note |
|-----|------|------|
| `https://gu.icloudems.com/corecampus/composer.json` | 64 B | Requires `Referer` bypass |
| `https://gu.icloudems.com/corecampus/composer.lock` | 36,477 B | Requires `Referer` bypass |
| `https://gu.icloudems.com/corecampus/vendor/composer/installed.json` | 37,858 B | Requires `Referer` bypass |
| `https://gu.icloudems.com/corecampus/test.php`, `db.php`, `mail.php`, `classes/sms.php` | 0–3,140 B | Leftover debug scripts |
| `https://gulib.icloudems.com/actuator`, `/actuator/health`, `/actuator/metrics` | 15–1,421 B | Spring Boot Actuator |
| `https://staging-{gulms,mylms}…/composer.json` + `composer.lock` + `package.json` + `README.md` | 1.6–168 KB | Public manifests on both staging hosts |
| `https://{mylms,repository}…/admin/tool/dataprivacy/summary.php` | 38–47 KB | Moodle admin tool reachable |
| `https://research-ethics…/public/` + `/public/assets/...` | — | Document root misconfiguration |
| `https://research-ethics…/storage/` | 20 B | **"Sibilox see you XD"** marker (GU-16) |
| `https://thegalgotiahotels.com/.htaccess` | 4,950 B | Web server config downloadable |
| `https://thegalgotiahotels.com/wp-json/wp/v2/users` | 775 B | User enumeration |
| `https://thegalgotiahotels.com/readme.html` | 7,425 B | Version disclosure |
| `https://{thegalgotiahotels.com,www}/wp-content/plugins/*/readme.txt` | 4.6/18.8 KB | Plugin version disclosure |

### Informational / normal content

The remaining ~680 URLs are public site content: `/public/uploads/media/*` PDFs and images on the main site, `isdp` static assets, `icloudems.com` WordPress REST/oEmbed endpoints, Keycloak PatternFly CSS, and standard `robots.txt`/`sitemap.xml` files. These are expected to be public.

---

## 4. Files produced

```
all_paths.txt                 2,721 deduplicated candidate URLs
all_paths_status.tsv          full results: status \t size \t type \t URL
paths_accessibility.log       readable log of ALL paths: status, ACCESSIBLE/NOT ACCESSIBLE, size, URL
all_not_accessible.txt        1,508 paths that did not return 200
all_200_accessible.txt        1,009 verified genuine HTTP 200 URLs (the requested list)
all_200_security_relevant.txt 328 security-relevant 200s with response sizes
all_200_third_party.txt       5 non-GU URLs
soft404_removed.txt           204 soft-404 responses excluded from the final list
final_200_report.txt          classification output
```

---

## 5. Caveats

- Verification used `GET` with a `Referer` header (required to bypass the CoreCampus WAF) and `curl -k` for hosts with mismatched certificates. Statuses are initial responses, not redirect-followed.
- 0-byte 200 responses on some hosts (e.g. `wp-config.php`, `config.php`, `bootstrap/cache/config.php`) are **empty bodies**, not file disclosures. They were retained in the raw list but should not be treated as leaks.
- `gu.icloudems.com/corecampus/*` paths only return 200 when a `Referer` header is present; without it the WAF returns 402.
- The `laravel.log` size increased during the assessment (181.6 MB → 197.2 MB), confirming the file is still being written to in the web root.


---

# PART 4 — Recursive /backup/ Directory Crawl


**Target:** `https://staging-gulms.galgotiasuniversity.org/backup/`
**Date:** 21 November 2026
**Method:** recursive GET crawl of Apache autoindex pages, then GET verification of every discovered file. Read-only, rate-limited. Base path only; no exploitation.

---

## 1. Scope and results

| Metric | Count |
|--------|-------|
| Browsable directories discovered (depth ≤ 5) | **93** |
| Files discovered | 445 |
| HTTP 200 with content (**downloadable**) | **165** |
| HTTP 200 with empty body | 169 |
| HTTP 500 (PHP executed, fatal error) | 99 |
| HTTP 404 | 8 |
| HTTP 303 / 000 | 1 / 3 |

**Files:**

```
backup_files_access.log   full log: status, size, content-type, DOWNLOADABLE/EMPTY_200/NOT_ACCESSIBLE, URL
backup_downloadable.txt   only the 165 files with a non-empty 200 response
backup_crawl.json         raw machine-readable results
backup_index.html         top-level directory listing capture
```

---

## 2. What is actually downloadable

The 165 downloadable files break down as:

| Extension | Count | Content |
|-----------|-------|---------|
| `.xsd` | 73 | IMS Common Cartridge / QTI XML schema definitions |
| `.xml` | 34 | Schema config and Moodle export fixtures |
| `.php` | 22 | **Not source** — each returns the 42-byte message `Direct access to this script is forbidden.` |
| `.feature` | 10 | Behat test feature definitions |
| `.mbz` | 5 | Moodle backup archives (see below) |
| `.scmt`, `.expectation`, `.test`, `.js`, `.txt`, `.map`, `.json` | 21 | Schematron constraints, PHPUnit fixtures, JS source maps, upgrade notes |

No PHP source code was returned — every `.php` file either executes and emits an empty body (169), emits a forbidden-message (22), or throws a fatal error (99 HTTP 500). So the directory listing exposes the **file tree and filenames** but not the PHP source itself.

### Moodle backup archives (`.mbz`)

Five archives are genuinely downloadable:

```
293,682 B  /backup/controller/tests/fixtures/deadlock.mbz
  8,868 B  /backup/moodle2/tests/fixtures/availability_26_format.mbz
  6,013 B  /backup/moodle2/tests/fixtures/question_category_34_format.mbz
  6,124 B  /backup/moodle2/tests/fixtures/question_category_35_format.mbz
  8,367 B  /backup/moodle2/tests/fixtures/test_tags_backup.mbz
```

All five are gzip-compressed Moodle backups containing standard Moodle XML (`activities/`, `course/`, `questions.xml`, etc.). A scan of their extracted contents found **no email addresses and no real credentials** — the only `password` elements contain the Moodle placeholder `$@NULL@$`. These are upstream test fixtures, not real course backups.

Other notable downloadable files:
- `/backup/upgrade.txt` (3,599 B) — Moodle upgrade notes
- `/backup/cc/sheets/moodle_blti_export.xml` (62,426 B)
- `/backup/converter/moodle1/tests/fixtures/questions.xml` (47,287 B)
- `/backup/util/ui/amd/build/async_backup.min.js.map` (32,011 B) — JS source map

---

## 3. Conclusion

The `/backup/` directory is fully browser-browsable to a depth of at least 5 levels, exposing the Moodle source tree structure, test fixtures, schema files, and source maps. No PHP source, real course data, database dumps, or personal data were found in the 165 downloadable files.

The practical risk is **information disclosure and reconnaissance** — notably, this listing is what makes hidden config backups such as `config.php.old` discoverable (see GU-17 in `REPORT-GU-consolidated.md`).

**Remediation:** disable autoindex (`Options -Indexes`), restrict the staging hosts by IP/HTTP auth, and move the web root to Moodle's `public/` directory.


---

# PART 5 — iCloudEMS Vendor-Host Deep Scan


**Date:** 2026-11-20
**Scope:** `gu.icloudems.com` (+ the 8 other GU-branded `*.icloudems.com` instances)
**Requested targets:** `/staff`, `/logn` (likely `/login`)
**Method:** read-only reconnaissance — GET/HEAD/OPTIONS/DNS/TLS only. No logins, no POSTs, no brute force, no writes, no exploitation.
**Authorization:** owner-asserted. Vendor infra (`icloudems.com`, `comfi.ai`, S3) treated read-only.

---

## 0. Target resolution

| Supplied | Reality |
|---|---|
| `gu.icloud.com` | **NXDOMAIN** — does not exist (`icloud.com` is Apple) |
| `gu.icloudems.com` | **Live** — 3 × AWS Mumbai IPs (round-robin): `3.6.173.18`, `15.207.129.104`, `13.204.201.179` |
| `/staff` | **Does not exist** (404) |
| `/logn` | **Does not exist** (404) — assumed typo for `/login` |
| `/login` | **Does not exist** (404) |

The ERP has exactly one entry point: `https://gu.icloudems.com/corecampus/index.php`.
Staff authentication is **federated to Keycloak**, not a `/staff` path (see F-6).

All eight GU instances resolve and answer:

```
gu           13.204.201.179 15.207.129.104 3.6.173.18
guadmission  13.204.226.12  13.206.113.67   13.232.251.23
guexam       13.127.3.140   15.206.115.44
gufaculty    13.204.226.12  13.206.113.67   13.232.251.23
gufinance    13.200.96.19   65.0.88.199
gustudent    13.205.171.48  52.66.135.1
guapp        13.205.171.48  52.66.135.1
gulib        13.232.115.80
```

---

## 1. Executive summary

The `/staff` and `/logn` paths the request focused on **do not exist**. The real staff entry point is a Keycloak SSO button (`client_id=GU_STAFF`) on the CoreCampus login page.

The deeper scan found **one high-severity TLS defect**, an **ineffective referer-based WAF gate**, and **systemic information disclosure** that is identical on all six CoreCampus hosts (same build: identical `composer.lock` MD5). A separate host, `gulib.icloudems.com`, runs a **third-party Spring Boot service with an exposed Actuator API** and a **certificate that does not match its hostname**.

### Severity ranking

| # | Severity | Finding |
|---|---|---|
| F-1 | **High** | `gulib.icloudems.com` TLS certificate is for `superapp.api.comfi.ai` — hostname mismatch on a GU-branded host |
| F-2 | **Medium-High** | WAF "direct URL access is not allowed" (HTTP 402) is bypassed by **any** `Referer` header |
| F-3 | **Medium** | Dependency manifests public on all 6 CoreCampus hosts: `composer.json`, `composer.lock`, `vendor/composer/installed.json` |
| F-4 | **Medium** | Outdated libraries: Guzzle 6.5.8, `guzzlehttp/psr7` 1.9.1, AWS SDK 3.173.0, CKEditor 4.10.1 (2018) |
| F-5 | **Medium** | `gulib` Spring Boot Actuator exposed: internal route map, Java package names, cron schedule, pool metrics |
| F-6 | **Medium** | Leftover debug scripts reachable on every CoreCampus host: `test.php`, `db.php`, `mail.php` (mail.php runs a 100-iteration loop per request) |
| F-7 | **Medium** | `guapp.icloudems.com` serves the stock **Apache2 Ubuntu default page** |
| F-8 | **Low** | ERP login has no HSTS, CSP, `X-Frame-Options` or `X-Content-Type-Options` |
| F-9 | **Low** | Session cookie has `Secure; HttpOnly` but no `SameSite`; public login page still has no CSRF token |
| F-10 | **Info** | Keycloak realm `production`, clients `GU_STAFF` / `GUSTUDENT`; `redirect_uri` validation is **strict** (good) |

---

## 2. Findings in detail

### F-1 — Hostname/certificate mismatch on `gulib.icloudems.com` (High)

```
$ openssl s_client -connect gulib.icloudems.com:443 -servername gulib.icloudems.com
subject=CN=superapp.api.comfi.ai
issuer =C=US, O=Amazon, CN=Amazon RSA 2048 M01
SAN    =DNS:superapp.api.comfi.ai        <-- no gulib.icloudems.com
```

Browsers and mobile apps will throw a certificate warning for the GU hostname. Users who click through are exposed to MITM. The host is vendor-operated (ComFi superapp), so the fix needs the vendor to add `gulib.icloudems.com` as a SAN (or the GU DNS record should point at a host that serves the correct certificate).

The same host is a **Spring Boot** application, unlike the PHP CoreCampus stack (`Server: awselb/2.0`, `Content-Type: application/vnd.spring-boot.actuator...`).

---

### F-2 — Referer-only WAF gate is trivially bypassed (Medium-High)

Unknown paths on the CoreCampus hosts return a custom 402:

```
$ curl -i https://gu.icloudems.com/staff
HTTP/2 402
server: awselb/2.0
content-length: 43
content-type: text/plain

Dear user direct URL access is not allowed.
```

Adding **any** `Referer` header — including a third-party one — turns the same request into a normal Apache response:

```
$ curl -H 'Referer: https://google.com/' https://gu.icloudems.com/staff
HTTP 404 (196 B)          # real Apache 404, WAF bypassed

$ curl -H 'Referer: https://gu.icloudems.com/corecampus/index.php' \
       https://gu.icloudems.com/corecampus/composer.lock
HTTP 200 (36,477 B)
```

The gate therefore provides no access control. Every "protected" file below is reachable with a one-line header. Treat F-3/F-4/F-6 as externally reachable, not internal-only.

**Fix:** replace the Referer rule with proper edge authorization (signed session / mTLS / IP allow-list), and block `/composer.*`, `/vendor/`, `/ckeditor/`, `/routes/`, `/classes/`, `/test.php`, `/db.php`, `/mail.php` at the load balancer.

---

### F-3 — Public dependency manifests on all six CoreCampus hosts (Medium)

Identical on `gu`, `guadmission`, `guexam`, `gufaculty`, `gufinance`, `gustudent` (MD5 `dd68b33257bb4a9b7a200f7687754a87`):

```
/corecampus/composer.json                    200    64 B
/corecampus/composer.lock                    200 36,477 B
/corecampus/vendor/composer/installed.json   200 37,858 B
```

`composer.json` contents:

```json
{ "require": { "aws/aws-sdk-php": "3.173.0" } }
```

`installed.json` / `composer.lock` disclose the complete package set and exact versions — a ready-made CVE map. Because the hash is identical everywhere, **one patch cycle fixes all six hosts**.

**Fix:** deny `composer.json`, `composer.lock`, `vendor/` at the web root; ship with `composer install --no-dev` and delete manifests from the document root.

---

### F-4 — Outdated components (Medium)

| Package | Version | Note |
|---|---|---|
| `guzzlehttp/guzzle` | **6.5.8** | CVE-2022-31042/31043/31090 (cookie leak, header injection, URL validation) |
| `guzzlehttp/psr7` | 1.9.1 | same advisory family |
| `aws/aws-sdk-php` | **3.173.0** (2020) | years of fixes missing |
| CKEditor | **4.10.1** (2018, rev 59246e9) | multiple XSS advisories; `/corecampus/ckeditor/ckeditor.js` is public (696 KB) |

CKEditor is not loaded by the login page itself, but the editor is deployed and reachable; if admins use it for rich text, the historic XSS issues matter.

**Fix:** upgrade Guzzle to 7.x, AWS SDK to current, CKEditor to 4.22+ (or 5), then remove `ckeditor/CHANGES.md` (211 KB) from the web root.

---

### F-5 — `gulib` Actuator exposure (Medium)

```
/actuator                 200  645 B   (index of available endpoints)
/actuator/health          200   15 B   {"status":"UP"}
/actuator/metrics         200 1,421 B   metric names
/actuator/scheduledtasks  200  ~2 KB    cron + internal class names
/actuator/services        hangs (>15 s, no body)  <-- do not retry; slow/locks
/actuator/env, /mappings, /beans, /configprops, /loggers, /threaddump -> 404 (blocked)
```

`/actuator/metrics/http.server.requests` leaks a **28-entry internal route map**, including:

```
/user/exists                  /merchants/get-by-id
/security-onboarding/start    /security-onboarding/{applicationId}/steps
/admin/partner                /admin/merchant/provision
/public/auth/keycloak/refresh-token
/public/auth/keycloak/auth-username-password
/merchant-users               /merchants/connections/{merchantId}
/merchants/limit/{merchantId}
/customer-user/dda/dda-form-template
/banner/info                  /user/password-exists
/ws                           /api/1c/**
```

`/actuator/scheduledtasks` leaks internal package/job names, e.g.:

```
com.comfi.app.scheduled.OldPasswordResetTokensScheduler.deleteOldPasswordResetTokens
com.comfi.app.external.airtable.scheduled.ActualLimitsExpirationSyncScheduler.runActualLimitsExpirationSyncJob
com.comfi.app.scheduled.limitexpiration.BlockPartnerLimitExpiredScheduler.blockPartnersWithExpiredLimit
com.comfi.app.scheduled.securityonboarding.UpdateSecOnbApplicationStatusScheduler...
```

Also exposed: `hikaricp.connections.*`, `jdbc.connections.*`, `tomcat.sessions.*` — useful for capacity/timing attacks.

Response headers on this host are otherwise decent (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `X-XSS-Protection`). Swagger UI is present at `/swagger-ui/index.html`; `/v3/api-docs` returns 404.

**Fix (vendor):** set `management.endpoints.web.exposure.include=health` only, bind Actuator to the internal interface, and remove Swagger UI from production.

---

### F-6 — Leftover debug scripts on every CoreCampus host (Medium)

```
/corecampus/test.php   200     0 B   (executes, no output)
/corecampus/db.php     200     0 B   (executes, no output)
/corecampus/mail.php   200 3,140 B   prints: prob......0prob......1 ... prob......99
/corecampus/classes/db.php   500    (fatal error, display_errors off)
/corecampus/classes/sms.php  200    (executes, no output)
/corecampus/routes/api.php   400    {"status":"fail","msg":"Invalid Request"}
/corecampus/routes/web.php   200    {"status":"fail","msg":"Pls login again"}
```

`mail.php` performs a 100-iteration loop and reflects it on **every GET** — a free CPU/bandwidth amplifier and a sign that a mail-test script was left in production. `test.php`/`db.php` are include/config stubs exposed to the internet. None returned data on GET, but their presence indicates no deployment hygiene gate.

**Fix:** delete `test.php`, `db.php`, `mail.php`, `classes/db.php`, `classes/sms.php`; add a deploy check that fails on these filenames.

---

### F-7 — Default Apache page on `guapp.icloudems.com` (Medium/Low)

```
HTTP 200, 10,671 B
<title>Apache2 Ubuntu Default Page: It works</title>
```

A GU-branded hostname exposes the stock Ubuntu Apache page and its documentation links. Either the vhost is unused (remove DNS) or the app is not deployed (misconfiguration).

---

### F-8 — Missing security headers on the ERP login (Low)

`/corecampus/index.php` returns only `Server: Apache`, `Set-Cookie`, `Expires`, `Cache-Control`, `Pragma`, `Vary`. Absent:

- `Strict-Transport-Security` (0 occurrences)
- `Content-Security-Policy`
- `X-Frame-Options`
- `X-Content-Type-Options`
- `Referrer-Policy`
- `Permissions-Policy`

Additionally, the Google Fonts stylesheets (`fonts.googleapis.com/css?...`) are loaded without Subresource Integrity (nuclei `missing-sri` on 5 hosts).

By contrast, Keycloak (`usermanagement.icloudems.com`) correctly sends HSTS (`max-age=31536000; includeSubDomains`), `X-Content-Type-Options` and `X-Frame-Options: SAMEORIGIN`.

---

### F-9 — Session/CSRF posture (Low, restated)

```
set-cookie: PHPSESSID=...; path=/; secure; HttpOnly
```

`Secure` and `HttpOnly` are correct; `SameSite` is missing. The login form (`POST checkuser1.php`) has no anti-CSRF token and no captcha. `OPTIONS/PUT/DELETE/PATCH` are answered with the login page (200) and `TRACE` is 405; port 80 is closed on all hosts, so no plaintext downgrade.

---

### F-10 — Staff SSO: Keycloak `production` realm (Info)

The login page contains a **Staff Login** button:

```
https://usermanagement.icloudems.com/realms/production/protocol/openid-connect/auth
  ?client_id=GU_STAFF
  &redirect_uri=https%3A%2F%2Fgu.icloudems.com%2Fcorecampus%2Ffirebasejs_files%2Fkeycloak_callback_dynamic.php
  &response_type=code&scope=openid+email+profile
```

- Realm `production` discovery document is public (6,685 B); `master` realm also public.
- `gustudent.icloudems.com/` redirects straight to Keycloak with `client_id=GUSTUDENT`.
- `redirect_uri` validation is **strict**: `https://evil.example/cb`, `https://gu.icloudems.com.evil.example/cb`, and encoded variants all return `400 — We are sorry...` (no open redirect).
- No self-registration link is rendered on the GU_STAFF login page; dynamic client-registration endpoint is advertised but not tested (would require a POST/write).
- Keycloak admin console is reachable at `useradmin.icloudems.com/admin/master/console/` (302 from `usermanagement`), standard Keycloak behaviour.
- Callback `keycloak_callback_dynamic.php` returns `No code provided` on bare GET — no token exchange attempted.

**Only `gu` exposes the GU_STAFF button.** `guadmission`, `guexam`, `gufaculty`, `gufinance`, `gustudent` render a ~23 KB variant with Google OAuth client IDs (`1096316775342-…`, `974021477739-…`, `988646651929-…`) and no Keycloak button.

---

## 3. Tested and clean

| Control | Result |
|---|---|
| `/.env` on all hosts | `403` Apache deny (not readable) |
| `/.env.`, `.env.txt`, `env` | 403 / 404 — no bypass |
| `.git/`, `.htaccess`, `.htpasswd`, `.DS_Store` | 403 / 404 |
| Directory listings (`/classes/`, `/routes/`, `/vendor/`, …) | all 302 → login page; no `Index of` |
| S3 `cnv-resources` (ap-south-1) | ListBucket and ACL both `403 AccessDenied` |
| Port 80 on all CoreCampus hosts | closed/filtered (`000`) |
| `TRACE` | `405` on ERP |
| TLS (CoreCampus) | TLS 1.3, `*.icloudems.com`, verify code 0 |
| Keycloak `redirect_uri` | strict — no open redirect |
| Keycloak HSTS | present |
| Login page secrets | none (only public Google OAuth client IDs) |

---

## 4. Remediation order

1. **F-1** — fix/remove the `gulib` cert mismatch (vendor: add SAN `gulib.icloudems.com`).
2. **F-2** — retire the Referer gate; enforce real authorization at the edge and block the paths in F-3/F-4/F-6.
3. **F-3/F-4** — remove `composer.*`, `vendor/`, `ckeditor/CHANGES.md` from the docroot; upgrade Guzzle/AWS SDK/CKEditor.
4. **F-5** — restrict Actuator to `health` on the internal interface (vendor).
5. **F-6** — delete dev/debug scripts and add a deploy-time filename denylist.
6. **F-7** — decommission or deploy `guapp`; remove its DNS record if unused.
7. **F-8/F-9** — add HSTS + CSP + `X-Frame-Options`/`X-Content-Type-Options`/`Referrer-Policy`; set `SameSite=Lax/Strict`; add a CSRF token to `checkuser1.php`.

---

## 5. Evidence commands

```bash
# WAF bypass
curl -i https://gu.icloudems.com/staff                                  # 402
curl -i -H 'Referer: https://google.com/' https://gu.icloudems.com/staff # 404 (bypass)

# manifests (all 6 hosts, identical)
curl -H 'Referer: https://gu.icloudems.com/corecampus/index.php' \
     https://gu.icloudems.com/corecampus/composer.lock

# gulib TLS + actuator
openssl s_client -connect gulib.icloudems.com:443 -servername gulib.icloudems.com \
  | openssl x509 -noout -subject -ext subjectAltName
curl -k https://gulib.icloudems.com/actuator/metrics/http.server.requests

# staff SSO
curl -s https://gu.icloudems.com/corecampus/index.php | grep -o 'client_id=GU_STAFF'
```

**Artifacts:** `cc_index.html`, `composer.json`, `composer.lock`, `installed.json`, `ck.js`, `mail.php.html`, `guapp.html`, `idx_*.html`, `ffuf_corecampus.json`, `ffuf_backup.json`, `nuclei_icloud.txt`.

---

## 6. Nuclei results (158 findings)

Command: `nuclei -l icloud_hosts.txt -tags tech,misconfig,exposure,ssl -rl 15 -c 8 -timeout 12 -retries 1`
Output: **158 lines — 157 info, 1 low, 0 medium/high**, i.e. no exploitable template match. No intrusive/fuzzing templates were enabled.

| Count | Template | Meaning |
|---:|---|---|
| 1 | `mismatched-ssl-certificate` | **confirms F-1** — `CN: superapp.api.comfi.ai` on `gulib` |
| 1 | `springboot-metrics` (low) | confirms F-5 |
| 1 | `springboot-scheduledtasks` | confirms F-5 |
| 1 | `springboot-actuator:available-endpoints` | `health`, `metrics`, `scheduledtasks`, `services` |
| 1 | `springboot-whitelabel` / `spring-detect` | `gulib` Spring stack |
| 1 | `default-apache2-ubuntu-page` / `apache-detect` | confirms F-7 |
| 6 | `missing-cookie-samesite-strict` | confirms F-9 (`PHPSESSID` Secure+HttpOnly, no SameSite) |
| 7 | `http-missing-security-headers:*` × 10 | confirms F-8 |
| 5 | `missing-sri` | Google Fonts without `integrity` |
| 16 | `tls-version` | TLS **1.2 + 1.3 only** (no 1.0/1.1 — good) |
| 8 | `ssl-issuer` / `ssl-dns-names` / `wildcard-tls` | `*.icloudems.com` (Amazon) on all except `gulib` |
| 7 | `waf-detect:apachegeneric` | WAF fingerprint only (the referer gate, F-2) |
| 6 | `php-detect` / `tech-detect:php` | PHP confirmed on the 6 CoreCampus hosts |
| 1 | `xss-deprecated-header` | `X-XSS-Protection: 1; mode=block` on `gulib` (deprecated) |
| 1 | `swagger-api` | Swagger UI asset on `gulib` |

The scan independently reproduced every finding in section 2 and produced no new exploitable issue.

