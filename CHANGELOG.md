# Changelog

All notable changes to MapHound. The format follows [Keep a Changelog](https://keepachangelog.com/)
and the project uses [Semantic Versioning](https://semver.org/).

## [1.3.1] - 2026-12-13

### Changed

- **AuthZ Replayer: second-session testing now supports session cookies, not just bearer tokens.**
  The Mini Repeater's second-account field (`applySecondSessionToken`) accepted only an
  Authorization-style token, so apps that key authorization off a session cookie instead couldn't
  be tested for BOLA/IDOR with a second account. Prefix the field with `Cookie: ` (e.g.
  `Cookie: sessionid=abc123`) to replay with a raw cookie instead. Chrome's `fetch()` forbids
  setting a `Cookie` header directly, so the request is routed through a single-use
  `declarativeNetRequest` session rule scoped to the exact URL (new `declarativeNetRequestWithHostAccess`
  permission), which is removed immediately after the request completes.

## [1.3.0] - 2026-12-13

### Added

- **AST taint analysis (`src/engine/intel/ast-taint.ts`).** Parses JavaScript with `acorn`, so
  source → sink flows are found in minified bundles that ship without source maps, followed
  through local functions and `message` handlers, with lexical scoping. TypeScript/JSX sources
  still use the line-based engine.
- **Accuracy benchmark (`tests/unit/benchmark.test.ts`).** Vulnerable and safe cases, run as
  source and as bundle.
- **ScopeGuard.** Paste a bug bounty program scope per site; the panel shows in/out of scope and
  the Mini Repeater refuses to send outside it.
- **Access sweep.** Replays extracted GET endpoints with cookies, without authentication and with
  a second test token, and lists the ones that need review.

### Changed

- Taint findings are titled **Possible** Source-to-Sink Flow instead of "Confirmed".
- Removed stray temporary files; Biome ignores `_local_research/`.

## [1.2.0] - 2026-11-28

### Added

- **Static Deobfuscation & Constant Folding Engine (`src/engine/intel/deobfuscate.ts`).**
  Zero-execution, linear-time static folding pre-processor wired into `analyze.ts` and `scan-job.ts`.
  Resolves concatenated string literals (`"/api/" + "v2/" + "admin"`), simple `const`/`let`/`var`
  string propagation, static template literals, `atob("...")` Base64 literals, `\xHH`/`\uHHHH`
  escapes, `String.fromCharCode(...)`, and bracket sink accesses (`window["ev" + "al"]`) before
  endpoint, sink, and secret scanning.
- **Interactive SVG Attack Surface & Architecture Topology Map (`src/entrypoints/workbench/TopologyGraph.tsx`, `src/engine/export/topology-svg.ts`).**
  Zero-dependency interactive SVG map inside the Full-Page Security Workbench with Pan/Zoom, 4
  layered columns (`Source Files / Chunks` → `API / GraphQL / WS` → `External / Cloud` →
  `Risks & Attack Chains`), clickable node detail drawer (jump to Code Viewer or Mini Repeater),
  1-click **`TOPOLOGY.svg`** download, and automatic inclusion in every exported ZIP.
- **Target-Contextual Smart Wordlist (`src/engine/export/wordlist.ts`).**
  Extracts deduplicated path segments, version/environment prefixes (`v1`, `v2`, `internal`,
  `staging`, `beta`), and resource names from JS sources, HTML comments, `robots.txt` and
  `sitemap.xml` into **`TARGET_WORDLIST.txt`** (exported in ZIP and fed into the Mini Repeater
  Combobox under _Target Wordlist Suggestions_).
- **GitHub Releases Distribution & Refreshed `v1.2.0` Visuals (`README.md`, `scripts/generate-preview.ts`).**
  Highlighted the 3-step GitHub Releases `.zip` → `chrome://extensions` → **Developer Mode** →
  **Load unpacked** installation flow and regenerated the 1280×800 Chromium showcase visuals.

## [1.1.0] - 2026-11-28

### Added

- **Context-Aware Mini Repeater Path Combobox & 1-Click Security Presets (`src/engine/verify/repeater.ts`, `RepeaterView.tsx`).**
  Upgraded the Mini Repeater URL field into a keyboard-accessible searchable Combobox (`↑`/`↓`/`Enter`/`Esc`)
  grouped into 3 categories: extracted endpoints/routes/live APIs/`robots.txt`/`sitemap.xml`,
  parameterized IDOR/SSRF/Open Redirect candidates with benign canary values, and 1-click presets
  (GraphQL Introspection, Host Header Canary, 403/Access Control headers, CORS Origin Reflection,
  and `.well-known` discovery files).
- **Host Header, SSRF & Open Redirect Parameter Hunter (`src/engine/intel/injection-surface.ts`, `Endpoints.tsx`).**
  Passively extracts `url`, `next`, `redirect`, `redirect_uri`, `dest`, `returnTo`, `callback`,
  `webhook`, `host`, `domain`, and object-ID parameters into an **Injection & Redirect Surface** card
  with 1-click **Open in Repeater** canary prefill.
- **CSRF Protection & State-Changing Request Auditor (`src/engine/audit/csrf-audit.ts`, `SecurityAudit.tsx`).**
  Correlates observed `POST`/`PUT`/`PATCH`/`DELETE` requests lacking CSRF headers/fields against
  weak `SameSite` cookies to flag **Verified CSRF Candidates** with 1-click defensive remediation &
  verification checklists.
- **Two-Session / Unauthenticated BOLA (IDOR) Comparison Matrix (`src/engine/verify/repeater.ts`, `RepeaterView.tsx`).**
  Added 1-click **Send Unauthenticated** (strips auth headers & cookies) and **Send 2nd Session**
  (user-supplied test token) replays with automatic **BOLA / Broken Access Control** verdict banners.
- **Rule Engine Confidence Scoring (`src/engine/workspace/confidence.ts`).**
  Added evidence-backed `High / Medium / Low` confidence badges and a global **High Confidence Only**
  filter toggle across Findings, Code Hints, and Security Audit.

## [1.0.1] - 2026-11-28

### Fixed & Calibrated

- **Vendor / 3rd-Party Library Isolation (`src/engine/intel/sinks.ts`, `attack-graph.ts`).**
  Internal `new Function()` / `eval()` optimizations inside `node_modules/`, `~/`, `_vendor/`,
  `webpack://` vendor paths, and known library signatures (`bluebird`, `lodash`, `jquery`, `core-js`,
  `zone.js`, `regenerator-runtime`) are now tagged `Info / Vendor Internal` and excluded from
  high-risk Attack Graph vulnerability chains.
- **WAF / Bot Protection & Analytics Cookie Separation (`src/engine/audit/cookies.ts`, `attack-graph.ts`).**
  Cookies belonging to Imperva Incapsula (`incap_ses_*`, `visid_incap_*`), DataDome (`datadome`),
  Cloudflare (`cf_clearance`, `__cf_bm`), Akamai (`_abck`, `bm_sz`), and analytics (`_ga`, `_gid`,
  `_gcl_*`) are excluded from session hijack Attack Graph chains and classified as low-priority
  `Bot Protection / Analytics Cookie` (`info`).
- **3rd-Party SDK / GTM Path Filtering (`src/engine/intel/endpoints.ts`, `attack-graph.ts`).**
  Google Tag Manager (`/debug/bootstrap`), Google Analytics (`/g/collect`), and third-party tracking
  hosts are classified as `external` and never treated as privileged first-party admin/auth nodes.

### Added

- **Benign Canary-Based DOM XSS & Taint Proof (`src/engine/runtime/canary-tracker.ts`, `runtime-hook.ts`, `CodeHints.tsx`).**
  Zero-payload, purely alphanumeric canary generator (`mhcanary` + 6 random chars) integrated with
  opt-in Runtime Guard to detect unsanitized reflections in `raw-html` (`innerHTML`/`insertAdjacentHTML`),
  `js-sink` (`eval`), `attribute`, or safe `escaped-text` contexts and report
  **Confirmed Unsanitized Canary Reflection (DOM XSS Candidate)** with stack evidence.

## [1.0.0] - 2026-11-28

### Added

- **Attack Graph & Vulnerability Correlation Engine (`src/engine/intel/attack-graph.ts`, `AttackGraphView.tsx`).**
  Correlates findings across source maps, taint flows, OAuth/OIDC, CORS/CSP/Cookie audits,
  `postMessage`, supply-chain, WebSocket, and Service Worker layers into visual multi-step Attack
  Chains (Account Takeover, Cross-Origin Data Exfiltration, DOM XSS to Session/Privilege Impact,
  Credential Abuse, Supply-Chain, and Real-Time/Worker chains) with composite risk scores (`0.0–10.0`)
  and 1-click HackerOne/Bugcrowd Chain Assessment reports.
- **Controlled In-Browser Mini Request Repeater & Response Diff (`src/engine/verify/repeater.ts`, `RepeaterView.tsx`).**
  User-triggered sandbox replay strictly restricted to the enabled site's origin, supporting custom
  HTTP methods, headers, JSON/text bodies, optional cookies, and side-by-side status, header, JSON-key,
  and line-level response diffs.
- **Modular Security Playbooks & Full-Page Security Workbench (`src/engine/workspace/playbooks.ts`, `workbench.html`).**
  Added **Bug Bounty Recon**, **CTF / Lab Solver**, and **Enterprise & Compliance** playbook presets
  plus a wide multi-column **Full-Page Security Workbench** (`workbench.html`) combining Attack Graph,
  Mini Repeater, Multi-Page Target Workspace, Findings/Triage, Code Viewer, and Security Audit.
- **Zero-Dependency Interactive `REPORT.html` (`src/engine/export/html-report.ts`).**
  Self-contained, searchable, filterable HTML report with visual Attack Graph chains and masked
  findings included in every ZIP export and downloadable directly from the Workbench.
- **Refreshed `v1.0.0` Showcase Visuals & Documentation (`scripts/generate-preview.ts`, `README.md`).**
  Regenerated `maphound-preview.png`, `maphound-intel-preview.png`, and
  `maphound-workbench-preview.png` (1280×800) from live Chromium renders and overhauled `README.md`
  for the `v1.0.0` flagship release.

## [0.9.0] - 2026-11-28

### Added

- **Service Worker, Web Worker & WebAssembly (`.wasm`) Surface Auditor (`src/engine/audit/worker-wasm-audit.ts`).**
  Inspects registered Service Workers (`navigator.serviceWorker.getRegistrations()`), Cache Storage
  names (`caches.keys()`), and SW `fetch`/`push`/`message` handlers for sensitive API caching and
  unvalidated `message` listeners. Detects Web Workers and `.wasm` modules, extracting WASM
  Import/Export tables and embedded readable URLs/debug symbols 100% locally.
- **Real-Time WebSocket Frame & JSON-RPC / Socket.IO Observer (`src/engine/runtime/ws-observer.ts`).**
  Upgraded IndexedDB non-destructively to schema **v7** (`runtimeWs` store). Under opt-in
  **Runtime Guard**, passively observes `WebSocket` URLs, subprotocols, JSON-RPC methods, Socket.IO
  events/rooms, GraphQL subscriptions, masked token indicators, and sensitive actions lacking auth fields.
- **AI-Ready Security Context Bundle & Local LLM Bridge (`src/engine/export/ai-context.ts`).**
  Generates automatically masked `CONTEXT_BUNDLE.md` prompt packages (1-click copy + ZIP export) and
  adds an opt-in, default-OFF **Local LLM Bridge** strictly restricted to `127.0.0.1` / `localhost`
  (Ollama & OpenAI-compatible local servers like LM Studio).
- **Passive Nuclei Template & Burp Suite / OWASP ZAP HAR 1.2 Export (`src/engine/export/nuclei-har.ts`).**
  Exports non-destructive passive `nuclei-template.yaml` drafts and standard HTTP Archive 1.2
  (`session.har`) files with redacted auth header values inside the ZIP and via 1-click UI buttons.
- **Large-Bundle Memory & IndexedDB Quota Hardening (`src/core/analyze.ts`, `src/core/scan-job.ts`).**
  Added LRU blob eviction (`evictOldBlobs`, 128 MB default budget) and bounded bundle text slicing
  (`10 MB` cap) for stable memory usage on very large minified bundles.

## [0.8.0] - 2026-11-28

### Added

- **Session-Based Multi-Page Target Workspace (`src/engine/workspace/target-workspace.ts`).**
  Upgraded IndexedDB non-destructively to schema **v6** (`triage` store) and added a top-level
  **Active Page / Target Workspace (`*.domain.com` — N pages)** switcher using `tldts` registrable
  domains. Merges and deduplicates endpoints, secrets, taint flows, OSINT hits, runtime API/DOM
  events, and unified `openapi.json` / ZIP exports across visited routes and sibling subdomains.
- **Client-Side Supply Chain & 3rd-Party Script Auditor (`src/engine/audit/supply-chain.ts`).**
  Offline auditing of cross-origin `<script>` and `<link rel="stylesheet">` tags for missing SRI
  (`integrity`) or `crossorigin` attributes, offline library version fingerprinting (`jQuery`,
  `Lodash`, `Angular`, `React`, `Moment`, `Handlebars`, `DOMPurify`, `Bootstrap`, `Axios`) against
  an embedded local advisory table, and web skimmer / exfiltration pattern detection
  (`sendBeacon`, `Image().src`, dynamic `<script>` reading password/card/cookie fields).
- **OAuth 2.0 / OIDC & SAML Auth Flow Auditor (`src/engine/audit/oauth-audit.ts`).**
  Passive inspection of URLs, hash fragments, source code `/authorize` calls, and runtime
  `postMessage` events for Implicit Flow (`response_type=token`/`id_token`), masked fragment token
  leakage, missing `state`/`nonce`/PKCE (`code_challenge`), suspicious `redirect_uri` candidates,
  and SAML query bindings.
- **Bug Bounty Triage Studio & HackerOne/Bugcrowd Report Generator (`src/engine/workspace/triage.ts`, `TriageControls.tsx`).**
  Persistent per-finding triage status (`unreviewed`, `confirmed`, `investigating`, `false_positive`)
  and researcher notes in IndexedDB. False positives are hidden by default (with a toggle to reveal)
  and stay suppressed across rescans; confirmed findings export as 1-click copyable HackerOne/Bugcrowd
  Markdown reports and `TRIAGE_REPORT.md` inside the ZIP alongside updated `results.sarif` CWE mappings.

## [0.7.0] - 2026-11-28

### Added

- **Passive Runtime API & GraphQL Observer (`src/engine/runtime/traffic-observer.ts`, `runtime-hook.ts`).**
  Read-only `fetch` / `XMLHttpRequest` observer injected only on enabled tabs via `chrome.scripting`
  (`MAIN` world) capturing REST/GraphQL methods, paths, HTTP status codes, auth header names (values
  never stored), request/response JSON shape keys, and GraphQL `operationName`/`query`/`mutation`/variable
  names. Merges into `Endpoints.tsx` (`Live Observed` badge) and enriches `openapi.json`.
- **Opt-In Runtime Guard (`src/engine/runtime/dom-guard.ts`, `CodeHints.tsx`).** Default-OFF passive
  instrumentation switch allowing users to observe live `window.postMessage` events and DOM sink calls
  (`innerHTML`, `eval`) with sanitized stack summaries under **Live Runtime Events**.
- **Controlled Safe Verification & Safe Snippets (`src/engine/verify/`).** User-triggered non-destructive
  checks for CORS origin reflection, `/graphql` introspection, `/.well-known/security.txt`, and
  `/.well-known/openid-configuration`, plus 1-click environment-variable-placeholder `curl` and Python
  `requests` snippets on endpoints and defensive `event.origin` remediation snippets on `postMessage` findings.
- **Custom Rules Studio & In-Browser ReDoS Guard (`src/engine/rules/custom-rules.ts`, `CustomRules.tsx`).**
  Upgraded IndexedDB non-destructively to schema **v5** (`customRules`, `runtimeApi`, `runtimeDom` stores).
  Users can author, toggle, and test custom regex rules in a live **Regex Playground** guarded by an
  in-browser ReDoS safety verifier before saving into the `scan-job.ts` and HTML audit pipelines.

## [0.6.0] - 2026-11-28

### Added

- **Scope-Aware Source-to-Sink Taint Flow Tracker (`src/engine/intel/taint.ts`).** Linear-time
  data-flow tracing across `const`/`let`/`var` assignments and destructuring from untrusted browser
  sources (`location.*`, `document.URL`, `document.referrer`, `window.name`, `URLSearchParams`,
  `postMessage` `event.data`, `localStorage`/`sessionStorage.getItem`) to dangerous sinks (DOM XSS,
  code execution, open redirect, prototype pollution), clearing taint on sanitizers and emitting
  **Confirmed Source-to-Sink Flow** traces (`L<source> → L<sink>`) in `CodeHints.tsx` and `results.sarif`.
- **`postMessage` & Client-Side AuthZ / IDOR Surface Analyzer (`src/engine/intel/authz-surface.ts`).**
  Detects `addEventListener('message', ...)` / `onmessage` handlers missing `.origin` validation,
  client-side authorization gates (`isAdmin`, `isSuperAdmin`, `role ===`, `permissions.includes`),
  and parameterized/predictable IDOR API endpoint candidates (`:userId`, `?accountId=`).
- **Cryptographic Weakness & Deep JWT Auditor (`src/engine/audit/crypto-audit.ts`).** Detects
  `Math.random()` in security contexts, weak hashes (`MD5` / `SHA-1`), AES ECB mode, hardcoded static
  IVs/salts, and performs offline deep JWT inspection (`alg: "none"`, `>30`-day token lifetimes, and
  privileged role/scope claims, always strictly masked) across source code, Web Storage, and cookies.
- **Burp / Postman Compatible OpenAPI 3.0.3 Generator (`src/engine/export/openapi.ts`).** Converts
  discovered endpoints, HTTP methods, path/query parameters, JSON request bodies, and `BearerAuth` /
  `ApiKeyAuth` schemes into standard `openapi.json`, downloadable/copyable directly from the
  **Endpoints** tab and bundled inside the exported ZIP archive.

## [0.5.0] - 2026-11-23

### Added

- **Raw HTTP Response Headers & Custom Debug Header Audit (`headers.ts`, `SecurityAudit.tsx`, `AUDIT.md`).**
  Captures all non-cookie HTTP response headers on the enabled document (including `X-Debug-*`,
  `X-Request-Id`, `X-Runtime`, `X-Backend-*`, `X-Version`, and other custom headers), automatically
  flags debug/internal/version-leaking custom headers as audit findings, and provides a collapsible
  **Raw Response Headers** table with 1-click copy.
- **HTML Source Comments & Meta Tag Extraction (`html-audit.ts`, `collector.content.ts`, `SecurityAudit.tsx`).**
  Walks the active page DOM (`NodeFilter.SHOW_COMMENT`) and `<meta>` tags (`generator`, `author`,
  `version`, `build`, `csrf-token` masked) purely locally, surfacing forgotten developer notes
  (`TODO`, `FIXME`, `BYPASS`, `INTERNAL`), hidden paths, version numbers, and masked token hints
  in the **HTML Source Comments & Meta** card and `AUDIT.md` (and feeding `<meta name="generator">`
  into stack hints).
- **On-Demand Standard Discovery Files (`robots.txt` & `sitemap.xml`, `discovery-files.ts`, `OsintView.tsx`).**
  Adds a user-triggered **Check robots.txt & sitemap.xml** button in the **OSINT** tab (zero
  background auto-fetching, zero brute-force) that parses `Disallow:`, `Allow:`, `Sitemap:` and
  `<loc>` URLs into clickable lists and includes them in both `OSINT.md` and `ENDPOINTS.md`.

## [0.4.1] - 2026-11-23

### Added

- **Passive Backend & Technology Stack Hints (`src/engine/audit/stack-hints.ts`).** Purely local,
  zero-extra-request technology fingerprinting that aggregates signals already collected by MapHound:
  - **Web server & reverse proxy banner detection** from `Server`, `X-Powered-By`, `Via`,
    `X-AspNet-Version`, `X-AspNetMvc-Version` and `X-Generator` headers (nginx, Apache, Cloudflare,
    CloudFront, Express, Next.js, PHP, ASP.NET, Tomcat, Jetty, etc.), with `low`/`info` findings
    when response headers disclose backend versions.
  - **Session cookie name fingerprinting** (names only, never values): `JSESSIONID` (Java/Spring/Tomcat),
    `PHPSESSID` (PHP), `ASP.NET_SessionId` / `.AspNetCore.*` (.NET), `connect.sid` (Node.js/Express),
    `csrftoken` + `sessionid` (Django), `_rails_session` (Ruby on Rails), and `XSRF-TOKEN` +
    `laravel_session` (Laravel).
  - **Cloud, BaaS/database, API layer & build-OS summary** uniting OSINT cloud buckets (S3, GCS,
    Azure Blob, R2), SDKs (`Supabase / PostgreSQL`, `Firebase / Firestore`), GraphQL/REST/WebSocket
    endpoints, and source-map build host OS (`Windows`, `macOS`, `Linux`).
- **Detected Stack & Server Hints UI & reports.** Added a top-level **Detected Stack & Server Hints**
  card in the **Audit** tab with provenance badges (`Header: ...`, `Cookie: ...`, `SDK: ...`,
  `OSINT: ...`) and included the summary table in both **`AUDIT.md`** and **`OSINT.md`**.

## [0.4.0] - 2026-11-23

### Added

- **Client-side architecture & dependency map (`Architecture` tab + `ARCHITECTURE.md`).** Linear-time
  extraction of `import`/`export` module dependencies, relative internal edges, file → API
  endpoint data flows, and third-party SDK detection (Stripe, Firebase, Sentry, Auth0, Supabase,
  Segment, PostHog, Mixpanel, Amplitude, Datadog, Clerk, LaunchDarkly, AWS SDK, OpenAI, Anthropic,
  GraphQL clients, Realtime WS). Includes a collapsible interactive module tree with click-to-view
  source preview and an auto-generated Mermaid `flowchart LR` diagram inside `ARCHITECTURE.md`.
- **HTTP security headers, cookie & Web Storage auditor (`Audit` tab + `AUDIT.md`).** Audits active
  document response headers (CSP weaknesses, HSTS, clickjacking `X-Frame-Options` /
  `frame-ancestors`, `X-Content-Type-Options`, `Referrer-Policy`, permissive CORS), `localStorage` /
  `sessionStorage` for JWTs, Bearer tokens and sensitive keys (strictly masked), and cookie
  `HttpOnly`, `Secure`, `SameSite` flags without adding any static permissions.
- **Version tracking: Snapshot & Diff engine (`Diff` tab + `DIFF.md`).** Upgraded IndexedDB to v4
  (`audits` and `snapshots` stores) with non-destructive migration. Tracks files, endpoints,
  routes, secret findings and code sinks across rescans and deployments, surfaces a **Changes /
  Diff** badge in the panel, and writes `DIFF.md` into the ZIP archive when differences exist.
- **SARIF v2.1.0 export (`results.sarif`) & 1-click disclosure drafts.** Exports masked secret
  findings and static code sinks in standard SARIF v2.1.0 format compatible with GitHub Code
  Scanning and VS Code SARIF Viewer, and adds a **Copy report draft** action on secret findings,
  endpoints, code sinks, and security audit items.
- **Offline Passive OSINT & 1-Click Launcher (`OSINT` tab + `OSINT.md`).** Linear-time offline
  extraction of cloud storage buckets (S3, GCS, Firebase, Azure Blob, Cloudflare R2), target
  subdomains, private RFC1918 IPs, masked local developer build paths, organizational/project
  attribution, and telemetry IDs from rebuilt source maps and bundles, paired with a zero-background-request
  1-click external OSINT & Google Dork launcher (`crt.sh`, Wayback Machine, `urlscan.io`, dorks).

### Changed

- **IndexedDB schema v4.** Added `audits` and `snapshots` object stores with non-destructive upgrade
  from v3.

## [0.3.0] - 2026-11-23

### Added

- **Attack surface & endpoint discovery (`Endpoints` tab + `ENDPOINTS.md`).** Linear-time lexer and
  extractors surface internal REST/GraphQL/auth/admin/WebSocket API endpoints with inferred HTTP
  methods, frontend router & file-system routes (React Router, Vue Router, Next.js `pages/` and
  `app/`, `__BUILD_MANIFEST`, SvelteKit), and developer comments (`TODO`, `FIXME`, `HACK`,
  `INTERNAL`, `BYPASS`, `SECURITY`). Exportable directly as TXT/JSON or bundled in the ZIP as
  `ENDPOINTS.md`.
- **Static code hints & sinks (`Code Hints` tab).** Separate from verified credential findings,
  flags first-party (`_vendor/` excluded) DOM XSS sinks (`dangerouslySetInnerHTML`, `innerHTML`,
  `outerHTML`, `insertAdjacentHTML`, `document.write`, `srcdoc`), code injection (`eval`,
  `new Function`, string timers), unverified `window.addEventListener('message')` handlers and
  wildcard `postMessage`, open-redirect candidates, and framework-specific sinks (`v-html`,
  `{@html}`, Angular bypass).
- **Next.js `__NEXT_DATA__` SSR props summary.** Locally parses `__NEXT_DATA__` on enabled sites
  into readable `pageProps` outlines, flags privilege/PII/credential-named paths with masked
  previews, and extracts embedded API paths.
- **In-panel source search & read-only code viewer (`Search` tab).** Dedicated Web Worker
  (`search.worker.ts`) searches rebuilt source trees in IndexedDB by plain text or regex with
  `_vendor/` toggle and opens any match, finding, endpoint, or sink in a read-only line-highlighted
  code viewer modal.
- **15 new ReDoS-proven secret detectors (40 → 55 rules).** Added detectors for Hugging Face org
  tokens, Replicate, Groq, OpenRouter, Perplexity, Cloudflare API tokens & Origin CA keys, Vercel,
  Heroku, Mailgun, Sentry DSN & auth tokens, Supabase PATs, publishable keys, and Postgres URLs.

### Changed

- **IndexedDB schema v3.** Added `intel` and `pages` object stores with automatic non-destructive
  upgrade from v2.

## [0.2.0] - 2026-11-20

### Added

- **Third-party and CDN origins.** Scripts from other origins (a site's CDN such as
  `a0.muscache.com`, sibling domains such as `airbnb.com` for `airbnb.com.tr`, vendors) are grouped
  by origin in the side panel with their script and map counts. **Allow & scan** asks Chrome for
  that one origin; **Allow & scan all** asks for every listed origin in a single prompt, with
  analytics and tag managers left out unless you include them. Allowed origins are stored on the
  site (`extraOrigins`), their skipped scripts and maps are queued at once, and new scripts from
  them are scanned automatically.
- Allowed origins are listed under the site and can be removed one by one; their host permission is
  revoked unless another site still needs it.
- Sibling domains of the same brand are marked as **related domain** and listed first.

### Changed

- **Subdomain scope uses the registrable domain** from the Public Suffix List (via `tldts`), private
  suffixes included. Enabling `https://app.example.com` with subdomains now covers `*.example.com`
  (so `cdn.example.com` is scanned), `www.airbnb.com.tr` covers `*.airbnb.com.tr`, and a site on a
  shared host such as `me.github.io` never widens to all of `github.io`. A site enabled with
  subdomains under 0.1 on a deeper host is disabled on update (its data is kept) and can be
  enabled again.
- Disabling a site also revokes the host permissions of all of its extra origins.
- If an extra origin's permission is revoked in Chrome, only that origin is dropped; the site stays.

## [0.1.0] - 2026-11-20

First release: per-site permissions and runtime collector, fetch and source map discovery, source
tree rebuild with Zip-Slip-safe ZIP export, 40 ReDoS-proven secret detectors with offline
validation, side panel, CI.
