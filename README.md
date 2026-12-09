# DevPulse CSP & Security Headers Studio

**100% Zero-Upload Content-Security-Policy Builder, HTTP Security Header Grader (`A+`–`F`), and RFC 9116 `security.txt` & AI-Crawler `robots.txt` Policy Studio (`connect-src 'none'`)**

- **Live Web App**: [https://allengoldon.github.io/csp-security-headers-studio/](https://allengoldon.github.io/csp-security-headers-studio/)
- **Privacy Guarantee**: Strict `default-src 'none'; connect-src 'none'` CSP — zero external CDNs, zero analytics, zero `innerHTML`, zero server uploads.

## Capabilities

1. **Interactive CSP Policy Builder & Linter**:
   - Visual directive editor + presets (`Zero-Upload Static`, `Modern SPA + API`, `SaaS + Stripe`, `Report-Only Rollout`) and existing CSP string importer.
   - Real-time security risk linting (`'unsafe-inline'`, `'unsafe-eval'`, wildcard `*`, `object-src 'none'`, `base-uri`, `frame-ancestors`, `http://` mixed origins).
   - Instant exports for **Cloudflare Pages (`_headers`)**, **Nginx**, **Vercel (`vercel.json`)**, **Apache (`.htaccess`)**, **HTML `<meta>`**, and **Raw HTTP Header**.
2. **HTTP Security Header Inspector & A+ to F Grader**:
   - Paste raw HTTP response headers (`curl -I`) or load a local `.txt`/`.headers` file -> instant `A+` to `F` grade and 100-point diagnostic breakdown across CSP, HSTS, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP/CORP, Server fingerprinting, CORS credentials, and `Set-Cookie` flags.
   - Copy-ready hardened server snippets for **Nginx**, **Cloudflare**, **Vercel**, and **Apache**.
3. **RFC 9116 `security.txt` & 14-Bot AI-Crawler `robots.txt` Generator**:
   - Validated `/.well-known/security.txt` builder with ISO-8601 `Expires` validation and HTTPS URI checks.
   - 14-bot AI-crawler `robots.txt` policy builder separating AI search/citation crawlers (`OAI-SearchBot`, `ChatGPT-User`, `PerplexityBot`, `Claude-SearchBot`, `Claude-User`, `Applebot`) from model training crawlers (`GPTBot`, `ClaudeBot`, `Google-Extended`, `CCBot`, `Bytespider`, `meta-externalagent`, `Amazonbot`, `Diffbot`).

## Build & Test

```bash
python3 -B scripts/build_site.py
python3 -B -m unittest discover -s tests -v
```
