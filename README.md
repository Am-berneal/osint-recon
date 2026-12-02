# OSINT Recon for VS Code

In-editor OSINT reconnaissance for pentesters and security researchers. Investigate a domain, IP, or email without leaving your editor.

## Features

- **Right-click → Investigate with OSINT Recon** on any selected text in any file.
- **Case File sidebar** — every target you investigate is saved and re-runnable.
- **Zero-setup sources** (no API key required): WHOIS, DNS records, certificate-transparency subdomain discovery (crt.sh), HTTP header & tech fingerprinting, IP geolocation/ASN.
- **Optional keyed sources**: Shodan, VirusTotal, Have I Been Pwned — enable in settings, keys stored via VS Code's secure SecretStorage, never in plaintext settings.
- **Aggregated report panel** per target, with Export to Markdown/JSON.
- **Case file export** — export your entire investigation history as one Markdown or JSON file.

## Getting started

1. Run **OSINT Recon: Investigate Target...** from the Command Palette, or right-click a domain/IP/email selected in any file.
2. Watch the report build in the panel.
3. Optionally run **OSINT Recon: Configure API Keys...** to add Shodan/VirusTotal/HIBP keys, then enable the matching source under Settings → OSINT Recon.

## Privacy

This extension makes no calls anywhere except directly to the OSINT sources you've enabled, from your own machine. There is no telemetry, no analytics, and no backend server.

## Settings

| Setting | Default | Description |
|---|---|---|
| `osintRecon.sources.crtsh` | `true` | Certificate-transparency subdomain discovery |
| `osintRecon.sources.shodan` | `false` | Shodan host lookups (needs API key) |
| `osintRecon.sources.virustotal` | `false` | VirusTotal reputation (needs API key) |
| `osintRecon.sources.hibp` | `false` | Have I Been Pwned breach checks (needs API key) |
| `osintRecon.network.timeoutMs` | `10000` | Per-request timeout |
| `osintRecon.network.concurrency` | `4` | Parallel lookups per investigation |

## Disclaimer

For authorized security research and testing only. You are responsible for complying with the terms of service of every third-party source you enable, and with applicable law.
