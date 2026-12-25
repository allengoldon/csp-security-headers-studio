#!/usr/bin/env python3
"""Zero-dependency static site generator for DevPulse CSP & Security Headers Studio."""

from __future__ import annotations

import hashlib
import html
import json
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]

SYNC_ROOT_FILES = (
    ".nojekyll",
    "index.html",
    "404.html",
    "sitemap.xml",
    "robots.txt",
    "llms.txt",
    "_headers",
    "manifest.webmanifest",
    "build-manifest.json",
)
SYNC_ROOT_DIRS = (
    "assets",
    "tools",
    "privacy",
    "about",
    "contact",
)


def rel_prefix(depth: int) -> str:
    return "./" if depth == 0 else "../" * depth


def rel_target(from_parts: list[str], to_parts: list[str]) -> str:
    from_dir = "/".join(from_parts) if from_parts else "."
    to_dir = "/".join(to_parts) if to_parts else "."
    rel = os.path.relpath(to_dir, from_dir)
    if rel == ".":
        return "./"
    return rel.rstrip("/") + "/"


def canonical_for(base_url: str, parts: list[str]) -> str:
    clean = base_url.rstrip("/")
    if not parts:
        return f"{clean}/"
    return f"{clean}/{'/'.join(parts)}/"


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def render_workbench_html(default_tab: str = "csp") -> str:
    return f"""  <section id="securityWorkbench" class="card" data-default-tab="{html.escape(default_tab)}" aria-label="Interactive CSP Policy Builder, HTTP Security Header Grader, security.txt and AI robots.txt Studio">
    <div class="mode-tabs" role="tablist" aria-label="Security Studio Modules">
      <button id="modeTabCsp" class="btn active" type="button">1. CSP Policy Builder &amp; Linter</button>
      <button id="modeTabGrader" class="btn" type="button">2. HTTP Security Header Grader (A+-F)</button>
      <button id="modeTabPolicies" class="btn" type="button">3. RFC 9116 security.txt &amp; AI robots.txt</button>
    </div>

    <!-- Panel 1: CSP Policy Builder & Linter -->
    <div id="panelCsp">
      <div class="toolbar-row">
        <div class="btn-group" role="group" aria-label="CSP Presets">
          <span class="muted-small">Presets:</span>
          <button id="cspPresetStrictBtn" class="btn btn-sm" type="button">Zero-Upload Static (connect-src 'none')</button>
          <button id="cspPresetSpaBtn" class="btn btn-sm" type="button">Modern SPA + API</button>
          <button id="cspPresetStripeBtn" class="btn btn-sm" type="button">SaaS + Stripe</button>
          <button id="cspPresetReportBtn" class="btn btn-sm" type="button">Report-Only Rollout</button>
        </div>
        <div class="btn-group">
          <span id="cspGradePill" class="pill pill-success">Grade A+</span>
          <span class="pill">Score: <strong id="cspScoreValue">100 / 100</strong></span>
        </div>
      </div>

      <div class="options-bar">
        <label><input id="cspReportOnlyCheckbox" type="checkbox"> Use <code>Content-Security-Policy-Report-Only</code></label>
        <label><input id="cspUpgradeInsecure" type="checkbox" checked> Include <code>upgrade-insecure-requests</code></label>
      </div>

      <div class="editor-header">
        <label class="editor-label" for="cspRawStringInput">Paste Existing CSP String to Import / Inspect</label>
        <button id="cspImportRawBtn" class="btn btn-primary btn-sm" type="button">Parse into Visual Directives</button>
      </div>
      <div class="mt-xs">
        <input id="cspRawStringInput" class="text-input mono full" type="text" aria-label="Raw CSP Policy String" placeholder="default-src 'none'; script-src 'self'; connect-src 'none'...">
      </div>

      <div class="workbench-grid mt-md">
        <div>
          <div class="directive-grid">
            <div class="field-group">
              <label for="cspDefaultSrc">default-src</label>
              <input id="cspDefaultSrc" class="text-input mono" type="text" value="'none'">
            </div>
            <div class="field-group">
              <label for="cspScriptSrc">script-src</label>
              <input id="cspScriptSrc" class="text-input mono" type="text" value="'self'">
            </div>
            <div class="field-group">
              <label for="cspStyleSrc">style-src</label>
              <input id="cspStyleSrc" class="text-input mono" type="text" value="'self'">
            </div>
            <div class="field-group">
              <label for="cspImgSrc">img-src</label>
              <input id="cspImgSrc" class="text-input mono" type="text" value="'self' data:">
            </div>
            <div class="field-group">
              <label for="cspFontSrc">font-src</label>
              <input id="cspFontSrc" class="text-input mono" type="text" value="'self'">
            </div>
            <div class="field-group">
              <label for="cspConnectSrc">connect-src</label>
              <input id="cspConnectSrc" class="text-input mono" type="text" value="'none'">
            </div>
            <div class="field-group">
              <label for="cspFrameSrc">frame-src</label>
              <input id="cspFrameSrc" class="text-input mono" type="text" value="'none'">
            </div>
            <div class="field-group">
              <label for="cspFrameAncestors">frame-ancestors</label>
              <input id="cspFrameAncestors" class="text-input mono" type="text" value="'none'">
            </div>
            <div class="field-group">
              <label for="cspObjectSrc">object-src</label>
              <input id="cspObjectSrc" class="text-input mono" type="text" value="'none'">
            </div>
            <div class="field-group">
              <label for="cspBaseUri">base-uri</label>
              <input id="cspBaseUri" class="text-input mono" type="text" value="'self'">
            </div>
            <div class="field-group">
              <label for="cspFormAction">form-action</label>
              <input id="cspFormAction" class="text-input mono" type="text" value="'self'">
            </div>
            <div class="field-group">
              <label for="cspWorkerSrc">worker-src</label>
              <input id="cspWorkerSrc" class="text-input mono" type="text" value="'none'">
            </div>
            <div class="field-group">
              <label for="cspManifestSrc">manifest-src</label>
              <input id="cspManifestSrc" class="text-input mono" type="text" value="'self'">
            </div>
            <div class="field-group">
              <label for="cspReportTo">report-to / report-uri</label>
              <div class="btn-group">
                <input id="cspReportTo" class="text-input mono" type="text" placeholder="csp-endpoint">
                <input id="cspReportUri" class="text-input mono" type="text" placeholder="/api/csp-report">
              </div>
            </div>
          </div>
        </div>

        <div class="editor-pane">
          <div class="editor-header">
            <span class="editor-label">Export Production CSP Snippet</span>
            <div class="btn-group">
              <button id="cspCopyOutputBtn" class="btn btn-sm" type="button">Copy Snippet</button>
              <button id="cspDownloadOutputBtn" class="btn btn-primary btn-sm" type="button">Download Config</button>
            </div>
          </div>
          <div class="btn-group" role="tablist" aria-label="CSP Output Format">
            <button id="cspOutCloudflareBtn" class="btn btn-sm active" type="button">Cloudflare _headers</button>
            <button id="cspOutNginxBtn" class="btn btn-sm" type="button">Nginx</button>
            <button id="cspOutVercelBtn" class="btn btn-sm" type="button">Vercel JSON</button>
            <button id="cspOutApacheBtn" class="btn btn-sm" type="button">Apache</button>
            <button id="cspOutMetaBtn" class="btn btn-sm" type="button">HTML &lt;meta&gt;</button>
            <button id="cspOutRawBtn" class="btn btn-sm" type="button">Raw Header</button>
          </div>
          <textarea id="cspOutputArea" class="code-textarea output-area" readonly spellcheck="false" aria-label="Generated CSP Config Output"></textarea>
        </div>
      </div>

      <div class="mt-md">
        <h2 class="pane-title">Live CSP Directive Risk Audit</h2>
        <div id="cspFindingsList" class="findings-list"></div>
      </div>
    </div>

    <!-- Panel 2: HTTP Security Header Inspector / Grader -->
    <div id="panelGrader" class="hidden">
      <div class="toolbar-row">
        <div class="btn-group">
          <span class="muted-small">Sample Dumps:</span>
          <button id="graderPresetAPlusBtn" class="btn btn-sm" type="button">Hardened Static (Grade A+)</button>
          <button id="graderPresetSaasBtn" class="btn btn-sm" type="button">Standard SaaS (Grade B/C)</button>
          <button id="graderPresetWeakBtn" class="btn btn-sm" type="button">Weak Legacy (Grade F)</button>
        </div>
        <div class="btn-group">
          <label class="file-label">Load .txt/.headers <input id="headersFileInput" type="file" accept=".txt,.headers,.log"></label>
          <button id="graderRunBtn" class="btn btn-primary btn-sm" type="button">Inspect &amp; Grade</button>
        </div>
      </div>

      <div class="kpi-grid">
        <div class="kpi-box">
          <div class="kpi-label">Security Grade</div>
          <div class="mt-xs"><span id="graderGradeBadge" class="grade-badge grade-B">B</span></div>
        </div>
        <div class="kpi-box">
          <div class="kpi-label">Total Score</div>
          <div id="graderScoreValue" class="kpi-value kpi-info">0 / 100</div>
          <div id="graderMetaSummary" class="kpi-sub">HTTP Response · 0 headers</div>
        </div>
        <div class="kpi-box">
          <div class="kpi-label">Execution Scope</div>
          <div class="kpi-value kpi-success">Local</div>
          <div class="kpi-sub">connect-src 'none' · Zero server upload</div>
        </div>
        <div class="kpi-box">
          <div class="kpi-label">Remediation Targets</div>
          <div class="kpi-value kpi-accent">4</div>
          <div class="kpi-sub">Nginx · Cloudflare · Vercel · Apache</div>
        </div>
      </div>

      <div class="workbench-grid">
        <div class="editor-pane">
          <label class="editor-label" for="rawHeadersInput">Paste Raw HTTP Response Headers (e.g., <code>curl -I https://example.com</code>)</label>
          <textarea id="rawHeadersInput" class="code-textarea" spellcheck="false" placeholder="HTTP/2 200&#10;Content-Security-Policy: ...&#10;Strict-Transport-Security: ..."></textarea>
        </div>
        <div class="editor-pane">
          <div class="editor-header">
            <span class="editor-label">Copy-Ready Hardened Server Config</span>
            <div class="btn-group">
              <button id="graderCopyFixBtn" class="btn btn-sm" type="button">Copy Fix</button>
              <button id="graderDownloadFixBtn" class="btn btn-primary btn-sm" type="button">Download Fix</button>
            </div>
          </div>
          <div class="btn-group" role="tablist" aria-label="Server Remediation Target">
            <button id="graderFixNginxBtn" class="btn btn-sm active" type="button">Nginx</button>
            <button id="graderFixCloudflareBtn" class="btn btn-sm" type="button">Cloudflare _headers</button>
            <button id="graderFixVercelBtn" class="btn btn-sm" type="button">Vercel vercel.json</button>
            <button id="graderFixApacheBtn" class="btn btn-sm" type="button">Apache .htaccess</button>
          </div>
          <textarea id="graderFixOutputArea" class="code-textarea output-area" readonly spellcheck="false" aria-label="Server Remediation Config"></textarea>
        </div>
      </div>

      <div class="mt-md">
        <h2 class="pane-title">Per-Header Diagnostic Breakdown</h2>
        <div id="graderChecksList" class="findings-list"></div>
      </div>
    </div>

    <!-- Panel 3: RFC 9116 security.txt & AI-Crawler robots.txt -->
    <div id="panelPolicies" class="hidden">
      <div class="workbench-grid">
        <!-- security.txt -->
        <div class="card">
          <div class="toolbar-row">
            <div>
              <h2 class="pane-title">RFC 9116 <code>/.well-known/security.txt</code> Builder</h2>
              <p class="muted-small">Required Contact + ISO-8601 Expires validation per RFC 9116.</p>
            </div>
            <span id="secTxtStatusPill" class="pill pill-success">RFC 9116 Valid</span>
          </div>

          <div class="directive-grid">
            <div class="field-group">
              <label for="secContactsInput">Contact (one per line: mailto:/https:)</label>
              <textarea id="secContactsInput" class="code-textarea compact" spellcheck="false">mailto:security@example.com
https://example.com/security-policy</textarea>
            </div>
            <div>
              <div class="field-group">
                <label for="secExpiresInput">Expires (ISO-8601 UTC)</label>
                <input id="secExpiresInput" class="text-input mono" type="text">
                <div class="btn-group mt-xs">
                  <button id="secExpires6mBtn" class="btn btn-sm" type="button">+6 Months</button>
                  <button id="secExpires1yBtn" class="btn btn-sm" type="button">+11 Months</button>
                </div>
              </div>
              <div class="field-group mt-xs">
                <label for="secLangInput">Preferred-Languages</label>
                <input id="secLangInput" class="text-input mono" type="text" value="en, de, ja">
              </div>
              <div class="field-group mt-xs">
                <label for="secCanonicalInput">Canonical URL</label>
                <input id="secCanonicalInput" class="text-input mono" type="text" value="https://example.com/.well-known/security.txt">
              </div>
            </div>
            <div class="field-group">
              <label for="secEncryptionInput">Encryption (PGP Key URL)</label>
              <input id="secEncryptionInput" class="text-input mono" type="text" value="https://example.com/.well-known/pgp-key.asc">
            </div>
            <div class="field-group">
              <label for="secAckInput">Acknowledgments URL</label>
              <input id="secAckInput" class="text-input mono" type="text" value="https://example.com/security/hall-of-fame">
            </div>
            <div class="field-group">
              <label for="secPolicyInput">Policy URL</label>
              <input id="secPolicyInput" class="text-input mono" type="text" value="https://example.com/vulnerability-disclosure">
            </div>
            <div class="field-group">
              <label for="secHiringInput">Hiring URL (optional)</label>
              <input id="secHiringInput" class="text-input mono" type="text" placeholder="https://example.com/careers/security">
            </div>
            <div class="field-group">
              <label for="secCsafInput">CSAF provider-metadata.json (optional)</label>
              <input id="secCsafInput" class="text-input mono" type="text" placeholder="https://example.com/.well-known/csaf/provider-metadata.json">
            </div>
          </div>

          <div class="editor-header mt-sm">
            <span class="editor-label">Generated <code>security.txt</code></span>
            <div class="btn-group">
              <button id="secCopyBtn" class="btn btn-sm" type="button">Copy security.txt</button>
              <button id="secDownloadBtn" class="btn btn-primary btn-sm" type="button">Download security.txt</button>
            </div>
          </div>
          <textarea id="secTxtOutputArea" class="code-textarea compact output-area mt-xs" readonly spellcheck="false" aria-label="Generated security.txt"></textarea>
          <div id="secTxtNotes" class="findings-list"></div>
        </div>

        <!-- AI robots.txt -->
        <div class="card">
          <div class="toolbar-row">
            <div>
              <h2 class="pane-title">14-Bot AI Crawler &amp; Security <code>robots.txt</code></h2>
              <p class="muted-small">Separate AI search citations from model training &amp; block sensitive routes.</p>
            </div>
            <span id="robotsSummaryPill" class="pill pill-info">6 Allowed · 8 Blocked</span>
          </div>

          <div class="btn-group">
            <button id="robotsPresetSearchOnlyBtn" class="btn btn-sm" type="button">Allow AI Search, Block Training</button>
            <button id="robotsPresetOpenAllBtn" class="btn btn-sm" type="button">Open All AI Discovery</button>
            <button id="robotsPresetStrictBtn" class="btn btn-sm" type="button">Block All 14 AI Bots</button>
          </div>

          <div class="directive-grid mt-sm">
            <div class="field-group">
              <label for="robotsSitemapInput">Sitemap URL</label>
              <input id="robotsSitemapInput" class="text-input mono" type="text" value="https://example.com/sitemap.xml">
            </div>
            <div class="field-group">
              <label for="robotsLlmsInput">llms.txt Reference URL</label>
              <input id="robotsLlmsInput" class="text-input mono" type="text" value="https://example.com/llms.txt">
            </div>
            <div class="field-group">
              <label for="robotsSensitiveInput">Sensitive Disallow Paths (one per line)</label>
              <textarea id="robotsSensitiveInput" class="code-textarea compact" spellcheck="false">/admin/
/.env
/.git/
/api/internal/</textarea>
            </div>
            <div>
              <div class="field-group">
                <label for="robotsCrawlDelayInput">Optional Crawl-delay (seconds)</label>
                <input id="robotsCrawlDelayInput" class="text-input mono" type="text" placeholder="e.g. 5">
              </div>
              <div class="options-bar mt-sm">
                <label><input id="robotsWildcardAllow" type="checkbox" checked> Allow <code>User-agent: *</code></label>
              </div>
            </div>
          </div>

          <div id="aiBotsMatrix" class="bot-grid"></div>

          <div class="editor-header mt-md">
            <span class="editor-label">Generated <code>robots.txt</code></span>
            <div class="btn-group">
              <button id="robotsCopyBtn" class="btn btn-sm" type="button">Copy robots.txt</button>
              <button id="robotsDownloadBtn" class="btn btn-primary btn-sm" type="button">Download robots.txt</button>
            </div>
          </div>
          <textarea id="robotsOutputArea" class="code-textarea compact output-area mt-xs" readonly spellcheck="false" aria-label="Generated robots.txt"></textarea>
        </div>
      </div>
    </div>
  </section>"""


def render_result_compare_strip() -> str:
    return """  <aside class="dp-compare-strip" aria-label="Free Browser Security Studio vs Commercial DevSecOps Evidence Pack">
    <div class="dp-compare-head">
      <span class="dp-compare-kicker">Free Browser Grader vs. Automated DevSecOps &amp; GEO Evidence Packs</span>
      <span class="dp-compare-anchor">One-time purchase · Zero recurring SaaS · All-Access Bundle $99 Solo / $149 Agency</span>
    </div>
    <div class="dp-compare-grid">
      <div class="dp-compare-col">
        <h3>Free Browser Studio ($0 · Right Here)</h3>
        <p>Instant single-site CSP builder, A+–F HTTP header grader, and RFC 9116 <code>security.txt</code> / 14-bot <code>robots.txt</code> generator running 100% offline with <code>connect-src 'none'</code>.</p>
      </div>
      <div class="dp-compare-col dp-compare-col-pro">
        <h3>DevSecOps &amp; Vendor KYB Pack ($29 Solo / $59 Team) &amp; AI GEO Kit ($29 / $59)</h3>
        <p>Zero-dependency Python CLI auditing live TLS/SPF/DMARC/Headers + Dockerfiles + CISA KEV 4-Tier SLAs, printable white-label HTML→PDF SOC 2 evidence dossiers, and GitHub Actions PR gates.</p>
      </div>
    </div>
    <div class="dp-compare-actions">
      <a class="dp-compare-btn dp-compare-btn-primary" href="https://allengoldon.github.io/previews/devsecops-compliance-dossier.html" target="_blank" rel="noopener noreferrer">Preview Printable DevSecOps Dossier</a>
      <a class="dp-compare-btn" href="https://havsoul.gumroad.com/l/devsecops-evidence-pack" target="_blank" rel="sponsored noopener noreferrer">DevSecOps Evidence Pack ($29 / $59)</a>
      <a class="dp-compare-btn" href="https://havsoul.gumroad.com/l/ai-geo-audit-agency-kit" target="_blank" rel="sponsored noopener noreferrer">AI GEO Agency Kit ($29 / $59)</a>
      <a class="dp-compare-btn" href="https://havsoul.gumroad.com/l/devpulse-all-access-bundle" target="_blank" rel="sponsored noopener noreferrer">All-Access Bundle ($99 / $149)</a>
    </div>
    <div class="dp-compare-guides">
      <strong>Interactive Sandboxes &amp; Security Playbooks:</strong>
      <a href="https://allengoldon.github.io/demos/devsecops-dockerfile-kev-sandbox.html" target="_blank" rel="noopener noreferrer">Dockerfile &amp; CISA KEV SLA Sandbox</a> ·
      <a href="https://allengoldon.github.io/demos/local-csv-invoice-auditor-sandbox.html" target="_blank" rel="noopener noreferrer">Local CSV Invoice Auditor Sandbox</a> ·
      <a href="https://allengoldon.github.io/guides/cisa-kev-sbom-soc2-compliance-playbook.html" target="_blank" rel="noopener noreferrer">CISA KEV, SBOM &amp; SOC 2 Playbook</a> ·
      <a href="https://allengoldon.github.io/guides/github-actions-sarif-openapi-dockerfile-pr-gate-guide.html" target="_blank" rel="noopener noreferrer">GitHub Actions SARIF PR Gate Guide</a> ·
      <a href="https://allengoldon.github.io/guides/index.html" target="_blank" rel="noopener noreferrer">All 8 Playbooks →</a>
    </div>
  </aside>"""


def render_ctas_section(products: list[dict[str, Any]]) -> str:
    cards: list[str] = []
    for item in products:
        extra = ""
        if item.get("secondary_url"):
            sec_label = item.get("secondary_label") or "Hosted MCP →"
            extra += f'<a class="btn btn-sm" href="{html.escape(item["secondary_url"])}" target="_blank" rel="{html.escape(item["rel"])}">{html.escape(sec_label)}</a>'
        if item.get("github_url"):
            extra += f'<a class="btn btn-sm" href="{html.escape(item["github_url"])}" target="_blank" rel="noopener noreferrer">GitHub Source →</a>'
        cards.append(
            f"""      <article class="cta-card">
        <div>
          <span class="pill">{html.escape(item["badge"])}</span>
          <h3>{html.escape(item["title"])}</h3>
          <p>{html.escape(item["description"])}</p>
        </div>
        <div class="btn-group">
          <a class="btn btn-primary btn-sm" href="{html.escape(item["url"])}" target="_blank" rel="{html.escape(item["rel"])}">{html.escape(item["cta_label"])}</a>
          {extra}
        </div>
      </article>"""
        )
    return (
        '  <section aria-label="Automated Security, AI Readiness MCPs and Commercial Packs">\n'
        '    <h2 class="section-heading">Automate Live Domain Audits, KEV Monitoring &amp; DevSecOps Evidence Packs</h2>\n'
        '    <div class="grid-3">\n'
        + "\n".join(cards)
        + "\n    </div>\n  </section>"
    )


def render_security_matrix() -> str:
    return """  <section class="card" aria-label="HTTP Security Header Grading Rubric">
    <h2 class="pane-title">HTTP Security Header Grading Rubric (100-Point Scale)</h2>
    <p class="muted-small">All header parsing, CSP directive linting, and server config generation execute locally in browser memory.</p>
    <div class="table-wrap mt-sm">
      <table class="data-table">
        <thead>
          <tr>
            <th>Security Control</th>
            <th>Weight</th>
            <th>Grade A+ Baseline</th>
            <th>Common Pitfalls Flagged</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td><code>Content-Security-Policy</code></td>
            <td>28 pts</td>
            <td><code>default-src 'none'</code> or <code>'self'</code>, <code>object-src 'none'</code>, <code>base-uri 'self'</code>, <code>frame-ancestors 'none'</code></td>
            <td><code>'unsafe-inline'</code>, <code>'unsafe-eval'</code>, wildcard <code>*</code>, <code>http://</code></td>
          </tr>
          <tr>
            <td><code>Strict-Transport-Security</code></td>
            <td>18 pts</td>
            <td><code>max-age=63072000; includeSubDomains; preload</code></td>
            <td>Missing header or <code>max-age &lt; 31536000</code></td>
          </tr>
          <tr>
            <td><code>X-Content-Type-Options</code></td>
            <td>12 pts</td>
            <td><code>nosniff</code></td>
            <td>MIME confusion / script execution on asset uploads</td>
          </tr>
          <tr>
            <td><code>X-Frame-Options</code> / <code>frame-ancestors</code></td>
            <td>12 pts</td>
            <td><code>DENY</code> + CSP <code>frame-ancestors 'none'</code></td>
            <td>Clickjacking exposure when omitted</td>
          </tr>
          <tr>
            <td><code>Referrer-Policy</code> &amp; <code>Permissions-Policy</code></td>
            <td>18 pts</td>
            <td><code>no-referrer</code> / <code>strict-origin-when-cross-origin</code> + locked sensors</td>
            <td>URL query token leaks &amp; unrestricted hardware APIs</td>
          </tr>
          <tr>
            <td>COOP/CORP + Fingerprint/CORS/Cookie</td>
            <td>12 pts + Guardrails</td>
            <td><code>same-origin</code> isolation, hidden versions, <code>Secure; HttpOnly; SameSite</code></td>
            <td><code>ACA-Origin: *</code> with credentials, exposed <code>X-Powered-By</code></td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>"""


def render_sister_sites_section(sisters: list[dict[str, Any]]) -> str:
    cards: list[str] = []
    for site in sisters:
        cards.append(
            f"""      <article class="card">
        <span class="pill">Zero-Upload Suite</span>
        <h3>{html.escape(site["name"])}</h3>
        <p>{html.escape(site["summary"])}</p>
        <a class="btn btn-sm" href="{html.escape(site["url"])}" target="_blank" rel="noopener noreferrer">Open Suite →</a>
      </article>"""
        )
    return (
        '  <section aria-label="DevPulse Zero-Upload Web Suites">\n'
        '    <h2 class="section-heading">Sister Zero-Upload Developer &amp; AI Suites by DevPulse Labs</h2>\n'
        '    <div class="grid-3">\n'
        + "\n".join(cards)
        + "\n    </div>\n  </section>"
    )


def render_shell(
    *,
    cfg: dict[str, Any],
    current_parts: list[str],
    body_attr: str,
    title: str,
    description: str,
    canonical_url: str,
    json_ld_blocks: list[dict[str, Any]],
    body_html: str,
) -> str:
    site = cfg["site"]
    depth = len(current_parts)
    root_rel = rel_prefix(depth)

    home_href = rel_target(current_parts, [])
    csp_href = rel_target(current_parts, ["tools", "csp-policy-builder"])
    grader_href = rel_target(current_parts, ["tools", "http-headers-grader"])
    policy_href = rel_target(current_parts, ["tools", "security-txt-ai-policy"])
    about_href = rel_target(current_parts, ["about"])
    privacy_href = rel_target(current_parts, ["privacy"])
    contact_href = rel_target(current_parts, ["contact"])

    def active_cls(target: list[str]) -> str:
        return ' class="active"' if current_parts == target else ""

    ld_tags = "\n".join(
        f'  <script type="application/ld+json">{json.dumps(block, ensure_ascii=False)}</script>'
        for block in json_ld_blocks
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="{html.escape(site['csp'])}">
  <title>{html.escape(title)}</title>
  <meta name="description" content="{html.escape(description)}">
  <meta name="robots" content="index, follow">
  <link rel="canonical" href="{html.escape(canonical_url)}">
  <link rel="icon" type="image/svg+xml" href="{root_rel}assets/icon.svg">
  <link rel="manifest" href="{root_rel}manifest.webmanifest">
  <link rel="stylesheet" href="{root_rel}assets/styles.css">
{ld_tags}
</head>
<body data-tool-page="{html.escape(body_attr)}">
  <header class="topbar">
    <div class="container topbar-inner">
      <a href="{html.escape(home_href)}" class="brand">
        <img src="{root_rel}assets/icon.svg" alt="DevPulse CSP &amp; Security Headers Studio icon">
        <span>{html.escape(site['short_name'])}</span>
        <span class="brand-badge">connect-src 'none'</span>
      </a>
      <nav class="nav-links" aria-label="Primary Navigation">
        <a href="{html.escape(home_href)}"{active_cls([])}>Security Studio</a>
        <a href="{html.escape(csp_href)}"{active_cls(["tools", "csp-policy-builder"])}>CSP Builder</a>
        <a href="{html.escape(grader_href)}"{active_cls(["tools", "http-headers-grader"])}>Header Grader</a>
        <a href="{html.escape(policy_href)}"{active_cls(["tools", "security-txt-ai-policy"])}>security.txt &amp; AI Policy</a>
        <a href="{html.escape(about_href)}"{active_cls(["about"])}>About</a>
        <a href="{html.escape(privacy_href)}"{active_cls(["privacy"])}>Privacy</a>
        <a href="{html.escape(contact_href)}"{active_cls(["contact"])}>Contact</a>
        <button id="themeToggleBtn" class="btn btn-sm" type="button">Dark Theme</button>
      </nav>
    </div>
  </header>

  <main class="container">
{body_html}
    <section class="dp-wl-banner" aria-label="White-Label Deliverable Preview and Upgrade">
      <span class="dp-wl-kicker">Live Printable DevSecOps Sample</span>
      <h2 class="dp-wl-title">Turn Security Header &amp; Supply-Chain Checks Into SOC 2 Evidence Dossiers</h2>
      <p class="dp-wl-desc">Preview a real white-label HTML/PDF DevSecOps compliance dossier (Container SBOM + CISA KEV 4-Tier SLA + 40-Q SOC 2 bank), and block unsafe headers automatically in GitHub PRs.</p>
      <div class="dp-wl-actions">
        <a class="dp-wl-btn dp-wl-btn-primary" href="https://allengoldon.github.io/previews/devsecops-compliance-dossier.html" target="_blank" rel="noopener noreferrer">Preview Live DevSecOps Dossier</a>
        <a class="dp-wl-btn" href="https://havsoul.gumroad.com/l/devsecops-evidence-pack" target="_blank" rel="noopener noreferrer">DevSecOps &amp; Vendor KYB Pack ($29 / $59)</a>
        <a class="dp-wl-btn" href="https://allengoldon.github.io/demos/devsecops-dockerfile-kev-sandbox.html" target="_blank" rel="noopener noreferrer">Dockerfile &amp; KEV Sandbox</a>
        <a class="dp-wl-btn" href="https://allengoldon.github.io/guides/cisa-kev-sbom-soc2-compliance-playbook.html" target="_blank" rel="noopener noreferrer">CISA KEV &amp; SOC 2 Playbook</a>
        <a class="dp-wl-btn" href="https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate" target="_blank" rel="noopener noreferrer">GitHub Marketplace PR Gate (Free)</a>
        <a class="dp-wl-btn" href="https://allengoldon.github.io/guides/index.html" target="_blank" rel="noopener noreferrer">All 8 Playbooks</a>
        <a class="dp-wl-btn" href="https://havsoul.gumroad.com/l/devpulse-all-access-bundle" target="_blank" rel="noopener noreferrer">All-Access Bundle ($99 / $149)</a>
      </div>
    </section>
  </main>

  <footer class="footer">
    <div class="container footer-inner">
      <span>Built by <strong>{html.escape(site['author'])}</strong> · Strict CSP <code>default-src 'none'; connect-src 'none'</code> · Zero uploads, zero tracking.</span>
      <div class="btn-group">
        <a href="{html.escape(privacy_href)}">Zero-Upload Privacy</a>
        <a href="https://apify.com/devpulse_labs/domain-tls-dns-security-mcp" target="_blank" rel="sponsored noopener noreferrer">Domain TLS/DNS MCP</a>
        <a href="https://havsoul.gumroad.com/l/devsecops-evidence-pack" target="_blank" rel="sponsored noopener noreferrer">DevSecOps Pack ($29/$59)</a>
        <a href="https://havsoul.gumroad.com/l/ai-geo-audit-agency-kit" target="_blank" rel="sponsored noopener noreferrer">AI GEO Kit ($29/$59)</a>
        <a href="https://havsoul.gumroad.com/l/devpulse-all-access-bundle" target="_blank" rel="sponsored noopener noreferrer">All-Access Bundle ($99/$149)</a>
      </div>
    </div>
  </footer>

  <div id="toastMsg" class="toast hidden" role="status" aria-live="polite"></div>
  <script src="{root_rel}assets/security-engine.js" defer></script>
  <script src="{root_rel}assets/app.js" defer></script>
</body>
</html>
"""


def build_home_body(cfg: dict[str, Any]) -> str:
    return "\n".join(
        [
            """  <section class="hero">
    <h1>CSP Policy Builder, HTTP Security Header Grader (A+–F) &amp; AI Policy Studio</h1>
    <p>Design strict Content-Security-Policy rules, grade raw HTTP response headers (A+ to F) with copy-ready Nginx/Cloudflare/Vercel/Apache remediation, and generate RFC 9116 <code>security.txt</code> + 14-bot AI-crawler <code>robots.txt</code> files — 100% locally in browser memory.</p>
    <div class="privacy-banner">
      <span><strong>Zero-Upload Security Guarantee:</strong> Enforced by <code>default-src 'none'; connect-src 'none'</code>. Internal staging headers, cookies, and CSP reports never leave your browser tab.</span>
      <div class="btn-group">
        <a class="btn btn-sm" href="https://apify.com/devpulse_labs/domain-tls-dns-security-mcp" target="_blank" rel="sponsored noopener noreferrer">Batch Audit Domains via MCP →</a>
        <a class="btn btn-primary btn-sm" href="https://havsoul.gumroad.com/l/devsecops-evidence-pack" target="_blank" rel="sponsored noopener noreferrer">DevSecOps Evidence Pack ($29/$59) →</a>
      </div>
    </div>
  </section>""",
            render_workbench_html("csp"),
            render_result_compare_strip(),
            render_ctas_section(cfg["featured_products"]),
            render_security_matrix(),
            render_sister_sites_section(cfg["sister_sites"]),
        ]
    )


def build_tool_page_body(cfg: dict[str, Any], tool: dict[str, Any]) -> str:
    return "\n".join(
        [
            f"""  <section class="hero">
    <h1>{html.escape(tool['h1'])}</h1>
    <p>{html.escape(tool['intro'])}</p>
  </section>""",
            render_workbench_html(tool["default_tab"]),
            render_result_compare_strip(),
            render_ctas_section(cfg["featured_products"]),
            render_security_matrix(),
        ]
    )


def build_info_pages(cfg: dict[str, Any]) -> dict[str, dict[str, str]]:
    site = cfg["site"]
    return {
        "about": {
            "title": f"About — {site['name']}",
            "description": "Architecture of DevPulse CSP & Security Headers Studio: client-side CSP linting, HTTP header grading (A+ to F), RFC 9116 security.txt validation, and 14-bot AI robots.txt policies.",
            "body": "\n".join(
                [
                    """  <section class="hero">
    <h1>About DevPulse CSP &amp; Security Headers Studio</h1>
    <p>Built by DevPulse Labs for security engineers, DevOps teams, and AI readiness consultants who need deterministic header grading and policy generation without uploading private headers or staging responses to external servers.</p>
  </section>
  <section class="grid-3">
    <article class="card">
      <h2 class="pane-title">1. Strict CSP &amp; Header Grader</h2>
      <p class="muted-small">Evaluates Content-Security-Policy directives, HSTS preload compliance, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP/CORP, CORS credential pitfalls, and cookie flags into an instant A+ to F grade.</p>
    </article>
    <article class="card">
      <h2 class="pane-title">2. RFC 9116 &amp; AI Crawler Governance</h2>
      <p class="muted-small">Generates validated <code>/.well-known/security.txt</code> files with ISO-8601 expiration checks alongside granular 14-bot AI <code>robots.txt</code> policies separating search citations from bulk training.</p>
    </article>
    <article class="card">
      <h2 class="pane-title">3. Cloud MCP &amp; Evidence Kits</h2>
      <p class="muted-small">Scale from single-site browser checks to automated domain fleets via <a href="https://apify.com/devpulse_labs/domain-tls-dns-security-mcp" target="_blank" rel="sponsored noopener noreferrer">Domain TLS/DNS Security MCP</a>, <a href="https://apify.com/devpulse_labs/cisa-kev-nvd-radar-mcp" target="_blank" rel="sponsored noopener noreferrer">CISA KEV &amp; NVD Radar MCP</a>, and the <a href="https://havsoul.gumroad.com/l/devsecops-evidence-pack" target="_blank" rel="sponsored noopener noreferrer">DevSecOps Evidence Pack ($29/$59)</a>.</p>
    </article>
  </section>""",
                    render_ctas_section(cfg["featured_products"]),
                ]
            ),
        },
        "privacy": {
            "title": f"Zero-Upload Privacy Policy — {site['name']}",
            "description": "Strict zero-upload, zero-telemetry privacy policy enforced by CSP default-src 'none' and connect-src 'none' on DevPulse CSP & Security Headers Studio.",
            "body": """  <section class="hero">
    <h1>Zero-Upload Privacy Policy</h1>
    <p>Every pasted HTTP response header dump, CSP policy, cookie diagnostic, and security.txt draft stays 100% inside your browser tab.</p>
  </section>
  <section class="card">
    <h2 class="pane-title">Technical Guarantees</h2>
    <ul>
      <li><strong>Strict Content Security Policy:</strong> <code>default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; manifest-src 'self'; connect-src 'none'; base-uri 'self'; form-action 'self'</code>.</li>
      <li><strong>Zero Outbound Network Calls:</strong> No <code>fetch()</code>, <code>XMLHttpRequest</code>, <code>navigator.sendBeacon()</code>, or WebSocket calls exist anywhere in the codebase.</li>
      <li><strong>Zero Unsafe DOM Injection:</strong> Built with pure <code>document.createElement</code> and <code>textContent</code> bindings with zero <code>innerHTML</code> or <code>eval()</code>.</li>
      <li><strong>Theme-Only Local Storage:</strong> Only your Light/Dark theme preference is saved in <code>localStorage</code>; pasted headers are never persisted or transmitted.</li>
      <li><strong>Auditable Open Source:</strong> Inspect the complete source code on <a href="https://github.com/allengoldon/csp-security-headers-studio" target="_blank" rel="noopener noreferrer">GitHub</a>.</li>
    </ul>
  </section>""",
        },
        "contact": {
            "title": f"Contact & Commercial Security Packs — {site['name']}",
            "description": "Report issues on GitHub, run automated Domain TLS/DNS & CISA KEV MCPs on Apify, or license DevSecOps Evidence Pack ($29/$59) and All-Access Bundle ($99/$149).",
            "body": "\n".join(
                [
                    """  <section class="hero">
    <h1>Contact, Support &amp; Production Security Kits</h1>
    <p>Need automated multi-domain TLS/DNS/Header audits, CISA KEV tracking, or white-label DevSecOps &amp; AI GEO client deliverables?</p>
  </section>
  <section class="card">
    <h2 class="pane-title">Direct Channels</h2>
    <ul>
      <li><strong>GitHub Issues &amp; PRs:</strong> <a href="https://github.com/allengoldon/csp-security-headers-studio/issues" target="_blank" rel="noopener noreferrer">allengoldon/csp-security-headers-studio Issues</a></li>
      <li><strong>Domain TLS/DNS &amp; Security Headers MCP:</strong> <a href="https://apify.com/devpulse_labs/domain-tls-dns-security-mcp" target="_blank" rel="sponsored noopener noreferrer">apify.com/devpulse_labs/domain-tls-dns-security-mcp</a></li>
      <li><strong>AI Site Readiness &amp; llms.txt Audit MCP:</strong> <a href="https://apify.com/devpulse_labs/ai-site-seo-llms-audit-mcp" target="_blank" rel="sponsored noopener noreferrer">apify.com/devpulse_labs/ai-site-seo-llms-audit-mcp</a></li>
      <li><strong>CISA KEV &amp; NIST NVD Radar MCP:</strong> <a href="https://apify.com/devpulse_labs/cisa-kev-nvd-radar-mcp" target="_blank" rel="sponsored noopener noreferrer">apify.com/devpulse_labs/cisa-kev-nvd-radar-mcp</a></li>
      <li><strong>DevSecOps &amp; Vendor KYB Evidence Pack ($29/$59):</strong> <a href="https://havsoul.gumroad.com/l/devsecops-evidence-pack" target="_blank" rel="sponsored noopener noreferrer">Gumroad Storefront</a></li>
      <li><strong>AI Search GEO/SEO Agency Delivery Kit ($29/$59):</strong> <a href="https://havsoul.gumroad.com/l/ai-geo-audit-agency-kit" target="_blank" rel="sponsored noopener noreferrer">Gumroad Storefront</a></li>
      <li><strong>DevPulse All-Access B2B &amp; MCP Bundle ($99/$149):</strong> <a href="https://havsoul.gumroad.com/l/devpulse-all-access-bundle" target="_blank" rel="sponsored noopener noreferrer">Complete 4-Kit + MCP Bundle</a></li>
    </ul>
  </section>""",
                    render_ctas_section(cfg["featured_products"]),
                ]
            ),
        },
    }


def build_site(project_root: Path = PROJECT_ROOT) -> dict[str, Any]:
    cfg = json.loads((project_root / "config" / "site_config.json").read_text(encoding="utf-8"))
    site = cfg["site"]
    base_url = site["base_url"].rstrip("/")

    dist = project_root / "dist"
    if dist.exists():
        shutil.rmtree(dist)
    dist.mkdir(parents=True, exist_ok=True)

    (dist / "assets").mkdir(parents=True, exist_ok=True)
    write_text(dist / ".nojekyll", "")
    shutil.copy2(project_root / "src" / "css" / "styles.css", dist / "assets" / "styles.css")
    shutil.copy2(project_root / "src" / "js" / "security-engine.js", dist / "assets" / "security-engine.js")
    shutil.copy2(project_root / "src" / "js" / "app.js", dist / "assets" / "app.js")
    shutil.copy2(project_root / "src" / "assets" / "icon.svg", dist / "assets" / "icon.svg")

    headers_txt = (
        "/*\n"
        f"  Content-Security-Policy: {site['csp']}\n"
        "  X-Content-Type-Options: nosniff\n"
        "  X-Frame-Options: DENY\n"
        "  Referrer-Policy: no-referrer\n"
        "  Permissions-Policy: camera=(), microphone=(), geolocation=()\n"
    )
    write_text(dist / "_headers", headers_txt)

    manifest_obj = {
        "name": site["name"],
        "short_name": site["short_name"],
        "description": site["tagline"],
        "start_url": "./",
        "display": "standalone",
        "background_color": "#f8fafc",
        "theme_color": "#0f766e",
        "icons": [
            {
                "src": "assets/icon.svg",
                "sizes": "any",
                "type": "image/svg+xml",
                "purpose": "any",
            }
        ],
    }
    write_text(dist / "manifest.webmanifest", json.dumps(manifest_obj, indent=2) + "\n")

    sitemap_urls: list[str] = []

    home_canonical = canonical_for(base_url, [])
    home_ld = [
        {
            "@context": "https://schema.org",
            "@type": "SoftwareApplication",
            "name": site["name"],
            "url": home_canonical,
            "applicationCategory": "SecurityApplication",
            "operatingSystem": "Any",
            "description": site["tagline"],
            "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"},
            "publisher": {"@type": "Organization", "name": site["author"]},
        },
        {
            "@context": "https://schema.org",
            "@type": "FAQPage",
            "mainEntity": [
                {
                    "@type": "Question",
                    "name": "Are pasted HTTP response headers or staging CSP policies sent to any backend server?",
                    "acceptedAnswer": {
                        "@type": "Answer",
                        "text": "No. DevPulse CSP & Security Headers Studio enforces default-src 'none'; connect-src 'none' so every header dump, cookie flag audit, and security.txt draft stays strictly in browser memory.",
                    },
                },
                {
                    "@type": "Question",
                    "name": "Which server configurations can be exported from the A+ to F header grader?",
                    "acceptedAnswer": {
                        "@type": "Answer",
                        "text": "You can export hardened remediation configs for Nginx, Cloudflare Pages _headers, Vercel vercel.json, Apache .htaccess, HTML meta tags, and raw HTTP headers.",
                    },
                },
            ],
        },
    ]
    write_text(
        dist / "index.html",
        render_shell(
            cfg=cfg,
            current_parts=[],
            body_attr="home",
            title=f"{site['name']} — CSP Builder, HTTP Header Grader & security.txt",
            description=site["tagline"],
            canonical_url=home_canonical,
            json_ld_blocks=home_ld,
            body_html=build_home_body(cfg),
        ),
    )
    sitemap_urls.append(home_canonical)

    for tool in cfg["tools"]:
        parts = ["tools", tool["slug"]]
        canon = canonical_for(base_url, parts)
        tool_ld = [
            {
                "@context": "https://schema.org",
                "@type": "SoftwareApplication",
                "name": tool["seo_title"],
                "url": canon,
                "applicationCategory": "SecurityApplication",
                "operatingSystem": "Any",
                "description": tool["description"],
                "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"},
            },
            {
                "@context": "https://schema.org",
                "@type": "FAQPage",
                "mainEntity": [
                    {
                        "@type": "Question",
                        "name": f"Does {tool['nav_label']} run offline without sending internal headers?",
                        "acceptedAnswer": {
                            "@type": "Answer",
                            "text": "Yes. Browser-enforced Content-Security-Policy connect-src 'none' blocks outbound requests while grading headers and generating remediation configs locally.",
                        },
                    },
                    {
                        "@type": "Question",
                        "name": "How can teams enforce HTTP security headers and Dockerfile checks automatically in GitHub PRs?",
                        "acceptedAnswer": {
                            "@type": "Answer",
                            "text": "Use the free DevPulse AI-Ready PR Gate on GitHub Marketplace or the DevSecOps & Vendor KYB Evidence Pack ($29 Solo / $59 Team) for printable SOC 2 compliance dossiers.",
                        },
                    },
                ],
            },
        ]
        write_text(
            dist / "tools" / tool["slug"] / "index.html",
            render_shell(
                cfg=cfg,
                current_parts=parts,
                body_attr=tool["tab_id"],
                title=f"{tool['seo_title']} — {site['short_name']}",
                description=tool["description"],
                canonical_url=canon,
                json_ld_blocks=tool_ld,
                body_html=build_tool_page_body(cfg, tool),
            ),
        )
        sitemap_urls.append(canon)

    info_pages = build_info_pages(cfg)
    for slug, pdata in info_pages.items():
        parts = [slug]
        canon = canonical_for(base_url, parts)
        info_ld = [
            {
                "@context": "https://schema.org",
                "@type": "WebPage",
                "name": pdata["title"],
                "url": canon,
                "description": pdata["description"],
            }
        ]
        write_text(
            dist / slug / "index.html",
            render_shell(
                cfg=cfg,
                current_parts=parts,
                body_attr="info",
                title=pdata["title"],
                description=pdata["description"],
                canonical_url=canon,
                json_ld_blocks=info_ld,
                body_html=pdata["body"],
            ),
        )
        sitemap_urls.append(canon)

    not_found_body = """  <section class="hero">
    <h1>404 — Page Not Found</h1>
    <p>The requested CSP &amp; Security Headers Studio route does not exist. Jump back to one of our zero-upload security tools below.</p>
    <div class="btn-group">
      <a class="btn btn-primary" href="./">Return to Security Studio</a>
      <a class="btn" href="tools/csp-policy-builder/">CSP Builder</a>
      <a class="btn" href="tools/http-headers-grader/">HTTP Header Grader (A+-F)</a>
      <a class="btn" href="tools/security-txt-ai-policy/">security.txt &amp; AI robots.txt</a>
    </div>
  </section>"""
    write_text(
        dist / "404.html",
        render_shell(
            cfg=cfg,
            current_parts=[],
            body_attr="404",
            title=f"Page Not Found — {site['name']}",
            description="Page not found on DevPulse CSP & Security Headers Studio. Return to our zero-upload CSP builder and HTTP header grader.",
            canonical_url=home_canonical,
            json_ld_blocks=[],
            body_html=not_found_body,
        ),
    )

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    sitemap_entries = "\n".join(
        f"  <url><loc>{html.escape(u)}</loc><lastmod>{today}</lastmod></url>" for u in sitemap_urls
    )
    write_text(
        dist / "sitemap.xml",
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"{sitemap_entries}\n"
        "</urlset>\n",
    )

    robots_content = (
        f"# {site['name']} — AI Search & Crawler Policy\n"
        f"# LLMs index: {base_url}/llms.txt\n\n"
        "User-agent: *\nAllow: /\n\n"
        "User-agent: OAI-SearchBot\nAllow: /\n\n"
        "User-agent: ChatGPT-User\nAllow: /\n\n"
        "User-agent: PerplexityBot\nAllow: /\n\n"
        "User-agent: Claude-SearchBot\nAllow: /\n\n"
        "User-agent: Claude-Web\nAllow: /\n\n"
        "User-agent: Google-Extended\nAllow: /\n\n"
        "User-agent: GPTBot\nAllow: /\n\n"
        "User-agent: ClaudeBot\nAllow: /\n\n"
        f"Sitemap: {base_url}/sitemap.xml\n"
    )
    write_text(dist / "robots.txt", robots_content)

    llms_content = (
        f"# {site['name']}\n\n"
        f"> {site['tagline']}. 100% browser-local execution with strict default-src 'none'; connect-src 'none' CSP.\n\n"
        "## Interactive Zero-Upload Security Tools\n\n"
        f"- [Interactive CSP Policy Builder & Risk Auditor]({base_url}/tools/csp-policy-builder/): Design CSP Level 3 directives visually, lint XSS/clickjacking risks, and export Nginx, Cloudflare Pages, Vercel, Apache, and HTML meta snippets.\n"
        f"- [HTTP Security Header Inspector & A+ to F Grader]({base_url}/tools/http-headers-grader/): Paste raw HTTP response headers for instant A+ to F grading and copy-ready server hardening configs.\n"
        f"- [RFC 9116 security.txt & AI-Crawler robots.txt Generator]({base_url}/tools/security-txt-ai-policy/): Build validated /.well-known/security.txt disclosures and 14-bot AI search vs training robots.txt policies.\n\n"
        "## Interactive Sandboxes, Playbooks & White-Label Previews\n\n"
        "- [DevSecOps Dockerfile & CISA KEV 4-Tier SLA Sandbox](https://allengoldon.github.io/demos/devsecops-dockerfile-kev-sandbox.html): Zero-upload Dockerfile supply-chain linter with SARIF 2.1.0 export.\n"
        "- [Local CSV & Invoice Auditor Sandbox](https://allengoldon.github.io/demos/local-csv-invoice-auditor-sandbox.html): Zero-upload browser CSV duplicate and formula-injection auditor.\n"
        "- [Live White-Label DevSecOps Compliance Dossier Preview](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html): Interactive Print-to-PDF SOC 2 evidence deliverable.\n"
        "- [CISA KEV, SBOM & SOC 2 Compliance Playbook](https://allengoldon.github.io/guides/cisa-kev-sbom-soc2-compliance-playbook.html): Technical vulnerability triage and SLA evidence guide.\n"
        "- [GitHub Actions SARIF, OpenAPI & Dockerfile PR Gate Guide](https://allengoldon.github.io/guides/github-actions-sarif-openapi-dockerfile-pr-gate-guide.html): CI/CD gate implementation walkthrough.\n"
        "- [DevPulse Technical Playbooks Directory (8 Guides)](https://allengoldon.github.io/guides/index.html): Complete index of DevSecOps, GEO, FinOps, MCP, and E-Invoice guides.\n\n"
        "## Automated DevPulse Cloud MCPs (23 Live on Apify) & B2B Security Packs\n\n"
        "- [Domain TLS/SSL, DoH DNS & Security Headers Radar MCP](https://apify.com/devpulse_labs/domain-tls-dns-security-mcp): Live domain TLS, SPF/DMARC/CAA, and security header auditing via Apify Cloud MCP.\n"
        "- [AI Site Readiness (llms.txt) & SEO Auditor MCP](https://apify.com/devpulse_labs/ai-site-seo-llms-audit-mcp): Automated /llms.txt, 14-bot AI robots.txt, sitemap, and Schema.org auditing.\n"
        "- [CISA KEV & NIST NVD CVE Radar MCP](https://apify.com/devpulse_labs/cisa-kev-nvd-radar-mcp): Real-time CISA Known Exploited Vulnerabilities and NVD CVE priority intelligence.\n"
        "- [DevSecOps & Vendor KYB Evidence Pack ($29 Solo / $59 Team)](https://havsoul.gumroad.com/l/devsecops-evidence-pack): Zero-dependency security CLI, white-label Security Evidence Dossiers, and 40Q SOC 2 answer bank.\n"
        "- [AI Search GEO/SEO Agency Delivery Kit ($29 Solo / $59 Agency)](https://havsoul.gumroad.com/l/ai-geo-audit-agency-kit): White-label AI search readiness CLI auditor, llms.txt & 14-bot robots.txt patchers.\n"
        "- [DevPulse All-Access B2B & MCP Bundle ($99 Solo / $149 Agency)](https://havsoul.gumroad.com/l/devpulse-all-access-bundle): Complete source code for flagship B2B kits + Unified Audit Runner + All-23 Apify MCP bridges.\n"
    )
    write_text(dist / "llms.txt", llms_content)

    file_hashes: dict[str, str] = {}
    for file_path in sorted(dist.rglob("*")):
        if file_path.is_file():
            rel = str(file_path.relative_to(dist)).replace("\\", "/")
            file_hashes[rel] = hashlib.sha256(file_path.read_bytes()).hexdigest()

    html_count = len(list(dist.rglob("*.html")))
    build_manifest = {
        "name": site["name"],
        "base_url": base_url,
        "built_at": datetime.now(timezone.utc).isoformat(),
        "page_count": html_count,
        "file_count": len(file_hashes),
        "files": file_hashes,
    }
    write_text(dist / "build-manifest.json", json.dumps(build_manifest, indent=2) + "\n")
    return build_manifest


def sync_dist_to_root(project_root: Path = PROJECT_ROOT) -> list[str]:
    dist = project_root / "dist"
    synced: list[str] = []
    for fname in SYNC_ROOT_FILES:
        src = dist / fname
        if src.is_file():
            shutil.copy2(src, project_root / fname)
            synced.append(fname)
    for dname in SYNC_ROOT_DIRS:
        src_dir = dist / dname
        dst_dir = project_root / dname
        if dst_dir.exists():
            shutil.rmtree(dst_dir)
        if src_dir.is_dir():
            shutil.copytree(src_dir, dst_dir)
            synced.append(dname)
    return synced


def main() -> int:
    info = build_site(PROJECT_ROOT)
    synced = sync_dist_to_root(PROJECT_ROOT)
    print(f"Built {info['page_count']} HTML pages ({info['file_count']} files); synced {len(synced)} entries to root.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
