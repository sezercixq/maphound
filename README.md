<div align="center">

<img src="docs/assets/logo.svg" width="84" alt="MapHound logo">

# MapHound `v1.3.0`

**Local-first browser security workbench: static deobfuscation, source map recovery, interactive SVG Topology Map, Attack Graph correlation, Mini Repeater & BOLA matrix — 100% inside your browser.**

[![Latest Release](https://img.shields.io/github/v/release/sezercixq/maphound?label=Download%20ZIP&color=10b981)](https://github.com/sezercixq/maphound/releases/latest)
[![CI](https://github.com/sezercixq/maphound/actions/workflows/ci.yml/badge.svg)](https://github.com/sezercixq/maphound/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-10b981.svg)](LICENSE)
![Chrome Manifest V3](https://img.shields.io/badge/Chrome-Manifest%20V3-4285F4?logo=googlechrome&logoColor=white)
![55 detectors](https://img.shields.io/badge/detectors-55%2C%20ReDoS--proven-10b981)
![100% local](https://img.shields.io/badge/data-100%25%20local-18181b)

<img src="docs/assets/maphound-preview.png" alt="MapHound hero showcase — source map reconstruction, Attack Graph correlation, Mini Repeater, OpenAPI, SARIF, HAR and live Side Panel" width="100%">

</div>

Modern web applications ship minified bundles, source maps, client-side APIs, WebSockets, Service Workers, and WebAssembly modules. **MapHound** turns Chrome's Side Panel and a Full-Page **Security Workbench** into a complete, zero-telemetry client-side security workstation: no backend, no account, no cloud uploads, and **zero static `host_permissions`**.

---

## Live Views

### Attack Graph, Mini Repeater & Deep Security Audit

<img src="docs/assets/maphound-intel-preview.png" alt="MapHound Attack Graph, Live API/OpenAPI and Security Audit views" width="100%">

### Full-Page Security Workbench & Interactive `REPORT.html`

<img src="docs/assets/maphound-workbench-preview.png" alt="MapHound Full-Page Security Workbench with Attack Graph, Mini Repeater, Playbooks and Multi-Page Workspace" width="100%">

---

## Why MapHound?

| Capability                                                                                           | MapHound | Typical Secret Finders | Source Map Downloaders |
| ---------------------------------------------------------------------------------------------------- | :------: | :--------------------: | :--------------------: |
| Rebuilds original source trees (`src/` + `_vendor/`) from source maps                                |    ✅    |           ❌           |           ✅           |
| **Attack Graph & Vulnerability Correlation** across secrets, taint, OAuth, CORS & cookies            |    ✅    |           ❌           |           ❌           |
| **Scope-aware Source → Sink Taint Flow** & AuthZ/IDOR/Crypto/JWT auditing                            |    ✅    |           ❌           |           ❌           |
| **Passive Runtime API/GraphQL & WebSocket Observer** + **Mini Request Repeater & Diff**              |    ✅    |           ❌           |           ❌           |
| **Multi-Page Target Workspace (`*.domain.com`)**, **Playbooks** & **Bug Bounty Triage**              |    ✅    |           ❌           |           ❌           |
| **Supply Chain (SRI, Offline Library Fingerprinter, Skimmer)** + **OAuth/SAML** + **SW/WASM**        |    ✅    |           ❌           |           ❌           |
| **55 ReDoS-proven detectors** + **Custom Rules Studio** (in-browser ReDoS guard)                     |    ✅    |           ❌           |          n/a           |
| **Zero-dependency `REPORT.html`**, **SARIF v2.1.0**, **OpenAPI 3.0.3**, **Nuclei YAML**, **HAR 1.2** |    ✅    |           ❌           |           ❌           |
| Zip-Slip-safe export + **Zero static `host_permissions`** + 100% local (optional localhost Ollama)   |    ✅    |  usually `<all_urls>`  |         varies         |

---

## Core Capabilities

- **AST Taint Analysis, also on minified bundles.** Possible source → sink flows are found even when a site ships no source maps (`src/engine/intel/ast-taint.ts`).
- **ScopeGuard & Access Sweep.** Keep the Repeater inside a pasted program scope, and compare extracted GET endpoints with and without authentication.
- **Attack Graph & Vulnerability Correlation (`src/engine/intel/attack-graph.ts`).** Automatically links findings across OAuth/OIDC, unvalidated `postMessage`, Web Storage tokens, CORS reflection, DOM XSS taint flows, missing `HttpOnly` cookies, exposed secrets, supply-chain issues, and WebSocket/SW surfaces into visual chains with composite risk scores (`0.0–10.0`) and 1-click HackerOne/Bugcrowd chain reports.
- **Controlled In-Browser Mini Repeater & Response Diff (`src/engine/verify/repeater.ts`).** Replay observed APIs or extracted endpoints strictly within the enabled site's origin with custom methods, headers, or JSON bodies, and inspect side-by-side status, header, JSON-key, and line diffs.
- **Security Playbooks & Full-Page Security Workbench (`workbench.html`).** Switch between **Bug Bounty Recon**, **CTF / Lab Solver**, and **Enterprise & Compliance** profiles, or launch the wide multi-column Command Center in a full browser tab.
- **Source Map Reconstruction & 55 ReDoS-Proven Secret Detectors.** Handles `SourceMap`/`X-SourceMap` headers, `sourceMappingURL` comments, inline `data:` maps, index maps, and XSSI prefixes, with offline GitHub CRC32, JWT, and PEM validation plus a **Custom Rules Studio** with an in-browser ReDoS safety verifier.
- **Target Workspace & Bug Bounty Triage.** Merge findings, endpoints, and OpenAPI schemas across visited routes and sibling subdomains under one registrable domain (`tldts`), suppress false positives persistently across rescans, and generate `TRIAGE_REPORT.md`.
- **Supply Chain, OAuth/OIDC/SAML & SW/Worker/WASM Auditing.** Offline SRI checks, library version fingerprinting (`jQuery`, `Lodash`, `Angular`, `React`, `Moment`, `Handlebars`, `DOMPurify`, `Bootstrap`, `Axios`), web skimmer heuristics, OAuth Implicit Flow / PKCE / `state` / `redirect_uri` auditing, Service Worker cache/message inspection, and `.wasm` Import/Export & string extraction.
- **AI Audit Context Bundle & Strictly Local LLM Bridge.** Copy automatically masked `CONTEXT_BUNDLE.md` prompts or enable an opt-in, strictly `127.0.0.1` / `localhost` Ollama or LM Studio endpoint for root-cause explanations and patch suggestions.

---

## Export Bundle Contents (Zip-Slip-Safe)

Every exported ZIP archive (`maphound-<host>-<date>.zip`) contains rebuilt source trees plus structured reports:

| File                            | Description                                                                                            |
| ------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `REPORT.html`                   | Zero-dependency, searchable & filterable interactive HTML report with visual Attack Graph              |
| `TOPOLOGY.svg`                  | High-resolution 4-layer Attack Surface & Architecture Topology vector map                              |
| `TARGET_WORDLIST.txt`           | Target-contextual path & segment inventory derived from JS, HTML comments & discovery files            |
| `FINDINGS.md` / `findings.json` | Masked secret findings (raw values included in JSON only on explicit opt-in)                           |
| `TRIAGE_REPORT.md`              | HackerOne / Bugcrowd formatted report for confirmed findings (when present)                            |
| `ENDPOINTS.md` / `openapi.json` | Extracted & live-observed APIs, routes, `__NEXT_DATA__` and OpenAPI 3.0.3 spec                         |
| `AUDIT.md`                      | HTTP security headers, raw debug headers, HTML comments, cookies, storage, SRI, OAuth & SW/WASM        |
| `OSINT.md`                      | Passive cloud buckets, subdomains, internal IPs, build paths, stack hints & `robots.txt`/`sitemap.xml` |
| `ARCHITECTURE.md`               | Module dependency tree, third-party SDK inventory and Mermaid data-flow diagram                        |
| `DIFF.md`                       | Deployment/rescan snapshot diff (when changes exist)                                                   |
| `CONTEXT_BUNDLE.md`             | Masked AI-ready security audit prompt bundle                                                           |
| `results.sarif`                 | SARIF v2.1.0 log with CWE mappings for GitHub Code Scanning / CI                                       |
| `nuclei-template.yaml`          | Non-destructive passive `GET` verification draft                                                       |
| `session.har`                   | Standard HTTP Archive 1.2 (redacted auth headers) for Burp Suite & OWASP ZAP                           |
| `manifest.json`                 | Archive metadata, workspace summary, and skipped/third-party script inventory                          |
| `source/<host>/<script>/`       | Rebuilt `src/` and `_vendor/` trees with sanitized Zip-Slip-safe paths                                 |

---

## Quick Start

### Install from GitHub Releases (30 Seconds — No Store Required)

[![Download maphound-1.3.0-chrome.zip](https://img.shields.io/badge/GitHub%20Releases-Download%20maphound--1.3.0--chrome.zip-10b981?style=for-the-badge&logo=github)](https://github.com/sezercixq/maphound/releases/latest)

1. **Download & Extract:** Grab `maphound-1.3.0-chrome.zip` from [GitHub Releases](https://github.com/sezercixq/maphound/releases/latest) and unzip it locally.
2. **Load Unpacked in Chrome:** Open `chrome://extensions` → toggle **Developer mode** (top right) → click **Load unpacked** → select the extracted folder.
3. **Start Auditing:** Pin **MapHound**, click the toolbar icon to open the Side Panel (or launch the full-page **Workbench**), and click **Enable** on an authorized target origin.

### Build from Source

```bash
pnpm install
pnpm build       # produces .output/chrome-mv3
pnpm zip         # produces .output/maphound-1.3.0-chrome.zip
```

### Verify Locally

```bash
pnpm lint        # Biome lint & formatting
pnpm typecheck   # strict TypeScript
pnpm rules:check # 55 rules + ReDoS verification (recheck)
pnpm test        # Vitest unit test suite
VITE_MH_E2E=1 pnpm build && pnpm test:e2e  # Playwright Chromium E2E suite
```

---

## Privacy & Security

- **Zero static `host_permissions`:** Manifest declares only `sidePanel`, `offscreen`, `scripting`, `alarms`, `activeTab`, and `optional_host_permissions`. Sites are enabled one at a time via Chrome's permission prompt and can be revoked/purged at any time.
- **100% local:** No analytics, no telemetry, no remote APIs. The optional Local LLM bridge strictly blocks any host other than `127.0.0.1`, `localhost`, or `[::1]`.
- See [docs/PRIVACY.md](docs/PRIVACY.md) and [SECURITY.md](SECURITY.md) for details.

## License

[MIT](LICENSE)
