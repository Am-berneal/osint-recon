<p align="center">
  <img src="media/screenshots/logo-banner.png" width="96" alt="OSINT Recon logo" />
</p>

<h1 align="center">OSINT Recon</h1>
<p align="center"><em>Investigate without leaving your editor.</em></p>

<p align="center">
<strong><a href="#-quick-start">Quick start</a></strong> · <strong>VS Code Extension</strong> · <strong>TypeScript</strong> · <strong>Zero telemetry</strong> · <strong>License MIT</strong>
</p>

Right-click a domain, IP, or email anywhere in a file. Get WHOIS, DNS, subdomains, tech fingerprint, geolocation and reputation back as one report — in the editor you're already working in.

## Contents

- [OSINT Recon in 30 seconds](#-osint-recon-in-30-seconds)
- [The problem](#-the-problem)
- [What it does](#-what-it-does)
- [See it](#-see-it)
- [How it works](#-how-it-works)
- [Architecture](#-architecture)
- [Inside the risk engine](#-inside-the-risk-engine)
- [Built on the VS Code Extension API](#-built-on-the-vs-code-extension-api)
- [Quick start](#-quick-start)
- [Configuration](#-configuration)
- [Command reference](#-command-reference)
- [Project structure](#-project-structure)
- [Testing](#-testing)
- [Privacy, safety and honest limits](#-privacy-safety-and-honest-limits)
- [Roadmap](#-roadmap)
- [Contributing](#-contributing)
- [Brand](#-brand)
- [Team and license](#-team-and-license)

## ✦ OSINT Recon in 30 seconds

Pentesters and security researchers live in two places during recon: a terminal full of CLI tools, and an editor full of notes about what those tools found. OSINT Recon closes that gap.

| | |
|---|---|
| 🖱️ **Select, right-click, investigate** | Highlight a domain, IP, email, or username in any open file and choose *Investigate with OSINT Recon*. |
| 🗂️ **Every target becomes a case file entry** | The sidebar remembers what you've investigated, persisted across VS Code restarts. |
| ⚡ **Zero setup, by default** | WHOIS, DNS, subdomains, HTTP fingerprinting, and IP geolocation work with no API key, no account, no config. |
| 🔑 **Deeper sources, opt-in** | Shodan, VirusTotal, and Have I Been Pwned unlock with your own API key, stored in VS Code's encrypted SecretStorage — never in plaintext settings. |
| 🚦 **A verdict, not a wall of JSON** | A rule-based Risk Summary flags what actually matters — missing security headers, exposed admin subdomains, known CVEs, breach hits — ranked by severity. |

OSINT Recon supports reconnaissance. It is not a vulnerability scanner and not an exploitation framework.

## ✦ The problem

| Existing approach | Why it breaks | Failure mode |
|---|---|---|
| CLI tools (theHarvester, sublist3r, whois) | Each is its own terminal session, own output format, own copy-paste into notes | Context switching |
| Shodan/VirusTotal web dashboards | Separate browser tabs, separate logins, no link back to your other findings | Fragmented workflow |
| Raw JSON API responses | Technically complete, practically unreadable at a glance | No triage |
| Generic note-taking apps | No structure, no severity, no re-run button | No workflow |
| No existing VS Code extension | Recon has never lived where the rest of the job already happens | The gap this project fills |

## ✦ What it does

| Capability | Source | Key required? |
|---|---|---|
| 🪪 WHOIS | Direct WHOIS protocol query (port 43, via IANA referral chain) | No |
| 🌐 DNS records | A / AAAA / MX / TXT / NS / CNAME, with TTLs | No |
| 🔗 Subdomain discovery | Certificate-transparency logs via crt.sh | No |
| 🧩 HTTP fingerprint | Headers, server banner, detected stack (WordPress, Nginx, Cloudflare, React, Next.js, Express, PHP, ASP.NET, IIS, …) | No |
| 📍 IP geolocation / ASN | ip-api.com | No |
| 🛰️ Host intelligence | Shodan (open ports, hostnames, known CVEs) | Yes |
| 🦠 Reputation | VirusTotal (vendor detections) | Yes |
| 📧 Breach check | Have I Been Pwned (email targets) | Yes |
| 🚦 Risk Summary | Rule-based heuristics over all of the above | No |

## ✦ See it

<p align="center">
  <img src="media/screenshots/report-panel.png" width="420" alt="OSINT Recon report panel showing WHOIS, DNS, subdomains, HTTP headers, geolocation and reputation for a sample domain" />
</p>

<p align="center"><em>The actual report panel, rendered from the exact templates in <code>src/views/reportTemplate.ts</code> against sample data — not a mockup. A click on any target in the sidebar opens this, with every section collapsible and a Risk Summary pinned at the top.</em></p>

## ✦ How it works

The journey of one investigation:

1. **Select a target** — type one into the command, or select text in any file and right-click.
2. **Target type is sniffed** — domain, IP, email, or username, from the raw string.
3. **Applicable sources run concurrently**, capped by a configurable concurrency limit, each with its own timeout.
4. **Results are aggregated** into one `InvestigationReport` and saved to the case file.
5. **The Risk Summary is computed** from the structured results — never from guesswork.
6. **The report panel renders**, with every source as a collapsible card, and an Export to Markdown/JSON.

| Signal | Example | Severity |
|---|---|---|
| 🔴 Critical | Known CVE via Shodan · flagged malicious on VirusTotal | Immediate attention |
| 🟠 High | Sensitive subdomain exposed (`admin-dev.*`) · email found in a breach | Investigate soon |
| 🟡 Medium | Missing CSP/HSTS header · registration expiring within 30 days | Worth noting |
| ⚪ Low / Info | DNSSEC unsigned · version disclosure in headers · large attack surface | Context |

## ✦ Architecture

**Design principles**

| Principle | In practice |
|---|---|
| Zero-setup by default | Every free source works with no account, no key, no config file. |
| Opt-in, never silent, for keyed sources | Shodan/VirusTotal/HIBP are off until you enable them *and* supply a key. |
| Rule-based, not AI, until it's honestly AI | The Risk Summary is transparent heuristics today — see below — not a model guessing at risk. |
| No data leaves your machine except the lookups themselves | No telemetry, no analytics, no backend server in between you and crt.sh/Shodan/etc. |
| Secrets stay in SecretStorage | API keys are never written to `settings.json` or synced in plaintext. |
| The case file is yours | Everything persists in VS Code's local `globalState` — nothing is uploaded anywhere. |

**Data flow**

```
Target (string)
   → sniffTargetType()           src/utils/target.ts
   → investigateTarget()         src/services/investigator.ts
       ├─ whois, dns, http, subdomains, geoip      (always, if applicable)
       └─ shodan, virustotal, hibp                 (if enabled + keyed)
   → InvestigationReport { results: SourceResult[] }
   → computeRiskSummary()         src/services/riskSummary.ts
   → CaseStore.saveReport()       src/storage/caseStore.ts
   → showReportPanel()            src/views/reportPanel.ts
```

## ✦ Inside the risk engine

The Risk Summary is deliberately **not** a model — it's a fixed set of checks against structured data, so every flag is traceable to the exact value that triggered it. This is what's shipping today; an optional AI-narrative layer on top of it (bring-your-own API key) is on the roadmap, not a claim made now.

| Check | Source | Flags as |
|---|---|---|
| DNSSEC unsigned or absent | WHOIS | low |
| Registration expires within 30 days | WHOIS | medium |
| Missing `Content-Security-Policy` header | HTTP | medium |
| Missing `Strict-Transport-Security` header | HTTP | medium |
| `Server` / `X-Powered-By` discloses version or stack | HTTP | low |
| Subdomain name contains `admin`/`dev`/`staging`/`vpn`/`backup`/… | Subdomains | high |
| More than 30 subdomains discovered | Subdomains | info |
| Shodan reports known CVEs | Shodan | critical |
| More than 8 open ports | Shodan | medium |
| VirusTotal: any vendor flags malicious | VirusTotal | critical |
| VirusTotal: any vendor flags suspicious | VirusTotal | medium |
| Email appears in a known breach | HIBP | high |
| A source failed to respond | any | info |

```
severity(report) = highest severity among all triggered flags, ranked:
  critical > high > medium > low > info
headline(report) = the single highest-severity flag's message
```

Every flag surfaces both on the overall Risk Summary card and inline on the specific source's own card, so you can trace the verdict back to its evidence in one click.

## ✦ Built on the VS Code Extension API

| VS Code API | OSINT Recon usage | File |
|---|---|---|
| `TreeDataProvider` | Case File sidebar, one row per investigated target | `src/views/caseExplorer.ts` |
| `WebviewPanel` | The aggregated report, one panel per target | `src/views/reportPanel.ts` |
| `SecretStorage` | Shodan / VirusTotal / HIBP API keys, encrypted at rest | `src/commands/apiKeys.ts` |
| `Memento` (`globalState`) | Case file persistence across restarts | `src/storage/caseStore.ts` |
| `commands.registerCommand` | Command Palette + editor context-menu entries | `src/extension.ts` |
| `window.withProgress` | Live "Running WHOIS... / Enumerating subdomains..." status | `src/extension.ts` |
| `workspace.getConfiguration` | Source toggles, timeout, and concurrency settings | `src/services/investigator.ts` |

No runtime npm dependencies — WHOIS, DNS, and HTTP all run on Node's own `net`, `dns`, and `https` modules, so the packaged extension stays under 35 KB.

## ✦ Quick start

Requirements: Node.js 18+ and VS Code 1.85+.

```bash
git clone https://github.com/Am-berneal/osint-recon.git
cd osint-recon
npm install
```

**Run it live for development** — press `F5` in VS Code. This opens an Extension Development Host window with OSINT Recon already loaded.

**Try it in the dev window:**
1. `Ctrl+Shift+P` → `OSINT Recon: Investigate Target...`
2. Enter `crt.sh` (or any domain you own or are authorized to test)
3. Watch the report build, then try the right-click flow on any selected domain in a file

**Package it:**
```bash
npm run compile
npx vsce package --no-dependencies
```

## ✦ Configuration

| Setting | Default | Description |
|---|---|---|
| `osintRecon.sources.crtsh` | `true` | Certificate-transparency subdomain discovery |
| `osintRecon.sources.shodan` | `false` | Shodan host lookups (needs API key) |
| `osintRecon.sources.virustotal` | `false` | VirusTotal reputation (needs API key) |
| `osintRecon.sources.hibp` | `false` | Have I Been Pwned breach checks (needs API key) |
| `osintRecon.network.timeoutMs` | `10000` | Per-request timeout, in milliseconds |
| `osintRecon.network.concurrency` | `4` | Parallel lookups per investigation |

Run `OSINT Recon: Configure API Keys...` from the Command Palette to add Shodan/VirusTotal/HIBP keys — they're stored via VS Code's SecretStorage, then you flip the matching setting above to `true`.

## ✦ Command reference

| Command | Trigger | Does |
|---|---|---|
| `osintRecon.investigateTarget` | Command Palette / sidebar title bar | Prompts for a domain/IP/email and investigates it |
| `osintRecon.investigateSelection` | Right-click on selected text in any file | Investigates the selection |
| `osintRecon.openReport` | Click a target in the sidebar | Opens its saved report, or runs it if none exists yet |
| `osintRecon.refreshTarget` | Inline sidebar icon | Re-runs the investigation |
| `osintRecon.removeTarget` | Inline sidebar icon | Removes a target from the case file |
| `osintRecon.newCase` | Sidebar title bar | Clears the case file (keeps API keys) |
| `osintRecon.exportCase` | Sidebar title bar | Exports every saved report as one Markdown or JSON file |
| `osintRecon.setApiKeys` | Command Palette | Add/update/remove Shodan, VirusTotal, or HIBP keys |

## ✦ Project structure

```
osint-recon/
├── src/
│   ├── extension.ts            Entry point — wires commands, tree view, webview together
│   ├── types.ts                Shared types: Target, SourceResult, RiskSummary, …
│   ├── services/
│   │   ├── investigator.ts     Orchestrator — runs applicable sources concurrently
│   │   ├── riskSummary.ts      Heuristic risk engine
│   │   ├── whois.ts            Raw WHOIS protocol client
│   │   ├── dns.ts               A/AAAA/MX/TXT/NS/CNAME resolution
│   │   ├── subdomains.ts       crt.sh certificate-transparency lookup
│   │   ├── httpFingerprint.ts  Headers + tech-stack detection
│   │   ├── geoip.ts            ip-api.com geolocation/ASN
│   │   ├── shodan.ts           Shodan host lookup (keyed)
│   │   ├── virustotal.ts       VirusTotal reputation (keyed)
│   │   └── hibp.ts             Have I Been Pwned breach check (keyed)
│   ├── views/
│   │   ├── caseExplorer.ts     Sidebar TreeDataProvider
│   │   ├── reportTemplate.ts   Pure HTML/CSS report template — no 'vscode' import, screenshot/testable
│   │   ├── reportPanel.ts      Webview glue: creates the panel, wires messages, calls reportTemplate
│   │   └── icons.ts            Inline SVG icon set
│   ├── storage/caseStore.ts    Case file persistence (globalState)
│   ├── commands/apiKeys.ts     SecretStorage-backed key setup flow
│   ├── export/markdown.ts      Report → Markdown serializer
│   └── utils/
│       ├── target.ts           Target type sniffing (domain/ip/email/username)
│       └── http.ts             Dependency-free HTTP(S) client with redirects/timeout
├── scripts/
│   └── generate-screenshot.ts  Renders reportTemplate.ts with sample data and screenshots it (used for the README image above)
├── media/
│   ├── icon.png, activitybar.svg
│   └── screenshots/             README images — all generated, none hand-mocked
├── esbuild.js                  Bundler config
└── package.json                Commands, menus, settings contribution points
```

## ✦ Testing

```bash
npx tsc --noEmit -p .                      # strict type-check
npm run compile                             # production bundle via esbuild
ts-node scripts/generate-screenshot.ts      # regenerate the README screenshot from live templates
```

**Current state, honestly:** the extension is exercised manually via the `F5` Extension Development Host flow — select a target, confirm each source renders and fails gracefully, confirm export works. An automated test suite (unit tests for the WHOIS/DNS parsers, which are the most fragile pieces across different registries and record shapes) is on the roadmap, not yet in the repo.

## ✦ Privacy, safety and honest limits

**By design**

- 🔐 API keys never leave VS Code's encrypted SecretStorage; they're never written to `settings.json`.
- 🌐 No telemetry, no analytics, no backend server — every request goes directly from your machine to the source you enabled.
- 🧾 The Risk Summary is rule-based and fully inspectable; nothing is a model's guess presented as fact.
- 🛠️ For authorized security research and testing only. You're responsible for complying with the terms of service of every third-party source you enable, and with applicable law.

**Honest limits**

- WHOIS field parsing is regex-based and varies by registry/TLD — some fields may come back empty even when the raw response has them under a different label.
- `ip-api.com`'s free tier is HTTP-only (not HTTPS) and rate-limited to 45 requests/minute.
- The Risk Summary surfaces *signals*, not conclusions — a missing CSP header is a prompt to look closer, not proof of a vulnerability.
- Shodan/VirusTotal/HIBP free tiers carry their own rate limits; OSINT Recon surfaces their error messages rather than retrying silently.

## ✦ Decisions worth reviewing

Every nontrivial build has judgment calls baked into it. Here are ours, stated plainly rather than left implicit, so a reviewer (or a future contributor) can agree or push back on the actual reasoning instead of just the code:

| Decision | Why we made it this way | The trade-off we accepted |
|---|---|---|
| Risk Summary is rule-based heuristics, not an LLM call | A security tool that hallucinates a verdict is worse than one that states no verdict. Every flag here traces to one exact field in one exact source. | Less impressive-sounding than "AI-powered risk scoring" — and it is, on purpose. An LLM narrative layer is explicitly a future *addition*, not a replacement. |
| No runtime npm dependencies for WHOIS/DNS/HTTP | Keeps the bundle under 40 KB and removes a whole class of supply-chain risk for a security tool. | We hand-roll a WHOIS client and regex-based field parser instead of using a maintained `whois` package — more fragile across registries, see "Honest limits" above. |
| No caching layer in v0.1 | Simplicity: every investigation reflects live state, with no staleness bugs to reason about. | Re-running a target hits crt.sh/ip-api/Shodan fresh every time, which matters against their rate limits on repeated runs. |
| Keyed sources (Shodan/VirusTotal/HIBP) are opt-in, not auto-detected | A security tool that silently calls out to third parties with a user's key, without an explicit per-source toggle, is a trust problem waiting to happen. | One extra settings step for users who want the deeper sources, versus "it just works" if we'd auto-enabled on key detection. |
| Subdomain "sensitive name" flagging uses a fixed keyword list (`admin`, `dev`, `staging`, …) | Fast, free, and transparent — no training data, no false sense of precision. | Will both over-flag (e.g. `administrator-portal` meaning something benign) and under-flag naming conventions it doesn't know about. It's a prompt to look closer, not a verdict. |
| README screenshot is generated from synthetic sample data, not a live scan | Reproducible, and doesn't require scanning a real third-party domain just to illustrate the UI. | It shows the UI faithfully (it's the real template, see `scripts/generate-screenshot.ts`) but the *findings* in it are fictional — don't read `apt.meridian-sec.io` as a real assessment. |

**Not yet verified, stated outright:**

- No automated test suite exists for the WHOIS/DNS parsers yet — they've been exercised manually against a handful of TLDs/registries during development, not systematically across the format variety that's actually out there.
- The concurrency/timeout settings haven't been load-tested against a target with hundreds of subdomains — defaults are reasonable guesses, not measured optima.
- Marketplace and Open VSX publication status: check the badges/links at the top of this README for current state — this section won't be kept in sync with that by hand.

## ✦ Roadmap

- [ ] Optional AI-generated narrative summary on top of the existing heuristic flags (bring-your-own Gemini/OpenAI/Anthropic key)
- [ ] Short-TTL caching so re-running a target doesn't always hit crt.sh/ip-api fresh
- [ ] Automated unit tests for the WHOIS/DNS parsers
- [ ] Publish to the VS Code Marketplace and Open VSX
- [x] Screenshot in this README
- [ ] Demo GIF of the right-click → investigate → report flow
- [ ] MCP server mode — expose saved case targets/reports so other agentic tools (Claude Code, etc.) can query an investigation from outside VS Code

## ✦ Contributing

The codebase is deliberately split so that adding to it stays small and contained:

- **Add a new risk flag** — risk flags are pure functions in `src/services/riskSummary.ts` with the shape `(data) => RiskFlag[]`. A new heuristic (e.g. flagging an expiring TLS cert, or a newly-registered domain) is one function plus one line wiring it into `computeRiskSummary()` — no webview or rendering code to touch.
- **Add a new intel source** — each source (`whois.ts`, `dns.ts`, `subdomains.ts`, `httpFingerprint.ts`, `geoip.ts`, `shodan.ts`, `virustotal.ts`, `hibp.ts`) is a standalone module returning a typed result; wiring a new one into the pipeline means adding its `SourceTask` in `src/services/investigator.ts` and a renderer in `src/views/reportTemplate.ts`.
- **Change the report UI** — all rendering lives in `reportTemplate.ts`, which has no `vscode` import by design, so you can iterate on it and regenerate the README screenshot (`ts-node scripts/generate-screenshot.ts`) without launching the Extension Development Host.

There's no `CONTRIBUTING.md` yet — for now, an issue or a PR against one of the files above is the way in. Keep new sources read-only and rate-limit-aware (see "Honest limits" above), since that's the trust boundary the whole extension is built around.

## ✦ Brand

| Color | Hex | Used for |
|---|---|---|
| Teal | `#4ec9b0` | Accent, OK states, logo |
| Blue | `#569cd6` | Domain badge, links |
| Orange | `#ce9178` | Secondary accent |
| Critical red | `#ff5a6a` | Critical severity |
| High orange | `#ff8a5c` | High severity |
| Medium amber | `#f4b860` | Medium severity |

The mark: a magnifying glass whose lens doubles as a small network graph — investigation and connection in one shape. Files: `media/icon.png`, `media/activitybar.svg`.

## ✦ Team and license

Built by [Am-berneal](https://github.com/Am-berneal).

Released under the [MIT License](LICENSE).
