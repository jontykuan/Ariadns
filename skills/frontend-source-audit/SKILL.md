---
name: frontend-source-audit
description: Audit live website frontend source code (HTML, HTTP headers, JS bundles, config files) for client-side anomalies, hardcoded infrastructure pivots, missing security headers, and DOM/Web3 risks. Use when asked to inspect a target URL's source code, detect fake client-side telemetry/generators, extract hidden API/RPC/S3 endpoints, or generate a defensive frontend source audit report.
---

# Frontend Source Audit

Inspect public frontend assets of a target URL to surface client-side anomalies, exposed infrastructure pivots, and defensive security weaknesses.

## Workflow

Execute every step in order. Do not skip resolution of newly discovered domains or report generation.

### 1. Collect headers, HTML, and script bundles
Fetch the target URL (`verify=False` only for TLS inspection, realistic `User-Agent`, follow redirects), record HTTP security headers (`Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Strict-Transport-Security`, `Access-Control-Allow-Origin`), and collect all inline `<script>` blocks and external `<script src="...">` URLs (including `config.js`, `/assets/envs.js`, and Next.js/Webpack/Turbopack chunks).

Run the bundled scanner to automate extraction:
```bash
python skills/frontend-source-audit/scripts/audit_frontend.py <target_url>
```
**Done when**: Security headers are recorded and all reachable external JS bundles are fetched and scanned.

### 2. Trace hardcoded pivots and exposed infrastructure
Inspect every hit for hidden operational infrastructure and resolve any newly discovered domains/IPs (via DNS `A` lookup and ASN/WHOIS):
- **Internal/Admin endpoints**: `admin.*`, `api.*`, `/graphql`, `config.js`, `/assets/envs.js`, dev comments.
- **Shadow RPC / Cloud assets**: Alternate RPC URLs, S3/GCS bucket URLs (revealing cloud region and bucket names), WalletConnect project IDs, local build tags.
- **Web3 contracts & tokens**: `0x[a-fA-F0-9]{40}` addresses, DEX swap redirects, cloned launchpad identifiers.
- **Credentials & SourceMaps**: API keys, AWS `AKIA...` keys, JWTs, Telegram bot tokens, `sourceMappingURL`.

**Done when**: Every newly discovered domain/subdomain is DNS-resolved and mapped to its ASN/hosting provider.

### 3. Audit client-side anomalies and security weaknesses
Inspect the exact JS context around matched patterns for:
- **Fake client-side generators**: `setInterval` / `requestAnimationFrame` loops fabricating block heights, transaction counts, or validator lists when offline or unauthenticated.
- **High-risk Web3 signing**: Presence of blind-signing `eth_sign` alongside `personal_sign` / EIP-712.
- **DOM injection sinks**: `dangerouslySetInnerHTML`, `.innerHTML=`, `eval(`, `document.write(` paired with missing CSP.
- **Third-party supply-chain exposure**: Bundled ad networks and analytics trackers without CSP `script-src` restrictions.

Keep analysis strictly defensive: identify vulnerabilities, trace exact script evidence, and provide remediation steps. Never generate functional exploit payloads.

**Done when**: Every anomaly is verified against its exact script path and code snippet.

### 4. Write the per-target audit report
Write a structured Markdown report to `reports/<sanitized_domain>_source_audit.md` containing:
1. Target metadata and HTTP security header table.
2. Bundle/script inventory.
3. Verified anomalies, exposed infrastructure/pivots, and code evidence.
4. Defensive remediation recommendations.

**Done when**: The report file is written to disk and linked in the final response.
